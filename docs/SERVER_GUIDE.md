# QUIC Server Guide

This guide covers setting up and configuring QUIC servers in Erlang applications.

## Quick Start

```erlang
%% Start the QUIC application
application:ensure_all_started(quic).

%% Start a server with TLS certificates
{ok, _Pid} = quic:start_server(my_server, 4433, #{
    cert => CertDer,
    key => PrivateKey,
    alpn => [<<"h3">>, <<"myproto">>]
}).

%% Get the listening port (useful when using port 0)
{ok, Port} = quic:get_server_port(my_server).

%% Get the full bound address (resolves inet6 / {ip, _} / {ifaddr, _})
{ok, {IP, Port}} = quic:get_server_sockname(my_server).
```

## Server Configuration Options

### Required Options

| Option | Type | Description |
|--------|------|-------------|
| `cert` | binary | DER-encoded certificate |
| `key` | term | Private key (RSA or EC) |

### TLS Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `alpn` | [binary()] | `[<<"h3">>]` | ALPN protocols to advertise |
| `cert_chain` | [binary()] | `[]` | Additional certificate chain |
| `groups` | [atom()] | `[x25519, secp256r1, secp384r1]` | Accepted key-exchange groups in preference order (`x25519`, `secp256r1`, `secp384r1`, `x25519mlkem768`). A client whose `key_share` matches none of these but whose `supported_groups` does triggers a HelloRetryRequest. |
| `signature_algs` | [atom()] | historical list | Accepted/advertised signature schemes. The CertificateVerify scheme is the server's first choice the client also offered (`rsa_pkcs1_*` is never used for CertificateVerify). |
| `psks` / `psk_callback` | map / fun | - | TLS 1.3 external PSK; see [PSK.md](PSK.md). |

The signature scheme is derived from the server's key type by
default; `signature_algs` only needs setting to restrict or reorder
the advertised set. A server pinned to `groups => [secp256r1]`
exercises the HelloRetryRequest path for x25519-only clients that
also advertise `secp256r1`.

### Connection Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `idle_timeout` | integer | 30000 | Idle timeout in ms (0 = disabled); the handshake must also complete within it |
| `max_data` | integer | 786432 | Connection-level flow control limit |
| `max_stream_data_bidi_local` | integer | 524288 | Flow control limit for streams we open |
| `max_stream_data_bidi_remote` | integer | 524288 | Flow control limit for streams the peer opens |
| `max_stream_data_uni` | integer | 524288 | Flow control limit for unidirectional streams |
| `max_streams_bidi` | integer | 100 | Max bidirectional streams |
| `max_streams_uni` | integer | 100 | Max unidirectional streams |
| `max_datagram_frame_size` | integer | 0 | Datagram support (0 = disabled, RFC 9221) |

### Socket Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `extra_socket_opts` | list() | `[]` | Extra options for the listener socket |

Pass `inet6` (or an IPv6 `{ip, Addr}`) in `extra_socket_opts` to listen on
IPv6. The address family is inferred from these options; the default is IPv4.

```erlang
%% Listen on the IPv6 wildcard
quic:start_server(my_server, 4433, Opts#{extra_socket_opts => [inet6]}).

%% Bind to a specific IPv6 address
quic:start_server(my_server, 4433,
    Opts#{extra_socket_opts => [{ip, {16#2001, 16#db8, 0, 0, 0, 0, 0, 1}}]}).
```

On a host with several addresses, a `gen_udp` server that listens on all of
them may answer from another address than the one the client used, and
clients drop those packets (RFC 9000 Section 9). Bind it to one address, or
use `socket_backend => socket` on Linux, which answers from the address the
client sent to. On macOS and FreeBSD that option gives you a `gen_udp` server
and a `socket_backend_unavailable` warning.

Use `quic:get_server_sockname/1` to read the resolved `{IP, Port}` the listener
actually bound to, which is the reliable way to learn the address when it depends
on `inet6`, `{ip, _}` or `{ifaddr, _}`.

### Server Pool Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `pool_size` | integer | 1 | Number of listener processes; they share one port, also when the server is started on port 0 |
| `connection_handler` | function | - | Callback for new connections: returns `{ok, OwnerPid}`, or `{error, Reason}` to decline; a declined client is answered with CONNECTION_REFUSED |
| `alpn_handler` | fun/2 | - | Picks each connection's owner by the negotiated ALPN; see below |
| `max_connections` | integer or `infinity` | `infinity` | Cap on concurrent connections; a client past it is answered with CONNECTION_REFUSED. Connections whose client address is not yet validated do not count against a client whose address is. Set it on a server open to the internet: the default puts no limit on how many connections peers can hold. A distribution listener defaults to 1024 |
| `max_unvalidated_connections` | integer or `infinity` | 1024 | Connections whose client address is not yet validated (RFC 9000 Section 8.1), across the server's listener pool, past which a client without a token is sent a Retry, whatever `address_validation` says |
| `address_validation` | `never`, `always` or `fun(({IP, Port}) -> boolean())` | `never` | Whether a client must prove its address with a Retry before the server starts a connection for it (RFC 9000 Section 8.1.2). `always` sends a Retry to every client without a valid token. With `never`, a busy server still sends a Retry to a client without a token: past `max_unvalidated_connections`, or at `max_connections` while a client with a validated address would still fit. With a function, the listener calls it for each Initial without a valid token and sends a Retry when it returns `true`; see [Retry only under load](#retry-only-under-load) |
| `datagram_filter` | `fun((Source, Datagram) -> {ok, Datagram1} \| {ok, Datagram1, Source1} \| drop)` | - | Called for every datagram before the listener reads its connection ID; see "Filtering datagrams" below |
| `address_token_max_age_ms` | integer | 600000 | How long, in ms, a token the server sent in NEW_TOKEN lets the client skip the Retry on a later connection. Each such token does so once. A Retry token is accepted for at most 10 seconds, or for this value if it is lower |

#### Retry only under load

A Retry costs every new client a round trip. To send one only while
handshakes from addresses the server has not validated arrive faster than
usual, give `address_validation` a function:

```erlang
Counter = atomics:new(2, []),
Decide = fun(_Addr) ->
    Now = erlang:monotonic_time(second),
    case atomics:get(Counter, 1) of
        Now ->
            atomics:add_get(Counter, 2, 1) > 100;
        _ ->
            atomics:put(Counter, 1, Now),
            atomics:put(Counter, 2, 1),
            false
    end
end,
quic:start_server(my_server, 4433, Opts#{address_validation => Decide}).
```

The function gets the client's `{IP, Port}`, and the server sends a Retry
when it returns `true`. It is called only for an Initial without a valid
token: an Initial with a valid Retry or NEW_TOKEN token starts a validated
connection without calling it, so a returning client holding a NEW_TOKEN
token never pays for a Retry.

The function runs in the listener process, once in each listener of a
pool, and the listener serves nothing else while it runs. Keep it short, do
not block in it, and keep shared state in `atomics` or `counters` as above.
A function that crashes or returns something other than a boolean counts as
`true`, so the client gets a Retry, and the failure is logged at most once a
second. `max_unvalidated_connections` and `max_connections` still force a
Retry while the server is busy, whatever the function returns.

A refused client gets CONNECTION_CLOSE in an Initial packet and stops at
once instead of waiting for its handshake timeout (RFC 9000 Section
5.2.2). Each listener sends at most 100 of these per second and drops the
rest without a reply.

### Filtering datagrams

A UDP load balancer that speaks PROXY protocol version 2 puts a header in front of every datagram it forwards, naming the client. `datagram_filter` is a function the listener calls with each datagram and its source address, before it reads the connection ID. It returns:

- `{ok, Datagram1}` to route `Datagram1` in place of the datagram, with the source unchanged;
- `{ok, Datagram1, Source1}` to also make `Source1` the sender. It becomes the connection's peer address (`quic:peername/1`), and replies go to it;
- `drop` to discard the datagram.

```erlang
%% Remove a four byte header, keep the load balancer as the peer
Filter = fun(_Source, <<_Header:4/binary, Datagram/binary>>) -> {ok, Datagram};
            (_Source, _Short) -> drop
         end,
quic:start_server(my_server, 4433, Opts#{datagram_filter => Filter}).
```

A header is only worth believing from the load balancer, so check `Source` against its addresses before you use what the header says; anyone can send a datagram with a header of their own.

The filter works on both socket backends and on preferred-address sockets, after GRO splitting. Without it the receive path does no extra work.

It runs in the listener process, once per datagram, so it has to return quickly and must not call the listener. A call that raises, or returns anything else, drops that datagram and is logged at debug level; the listener keeps running. With a filter set, a listener on the `socket` backend that falls behind no longer drops datagrams for unknown connections before the hard queue bound, because it cannot tell which they are before the filter has run.

### Advanced Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `keep_alive_interval` | integer/atom | `disabled` | PING interval in ms (min 5000), or `auto` for half the idle timeout |
| `pmtu_enabled` | boolean | true | Enable Path MTU Discovery |
| `pmtu_max_mtu` | integer | 1500 | Maximum MTU to probe |
| `preferred_ipv4` | tuple | - | Preferred IPv4 address for migration |
| `preferred_ipv6` | tuple | - | Preferred IPv6 address for migration |
| `lb_config` | map | - | QUIC-LB configuration (draft-ietf-quic-load-balancers-22) |
| `socket_backend` | `gen_udp` or `socket` | `gen_udp` | How the listener reads and sends datagrams. `socket` is for Linux: it receives and sends in batches, and a server on all the addresses of a host answers from the one the client used. If the system does not tell that address, a `local_address_unavailable` warning is logged. On macOS and FreeBSD you get `gen_udp` and a `socket_backend_unavailable` warning |
| `reset_secret` | binary of 32 bytes or more | random | Key of the stateless reset tokens and of the address validation tokens. Give servers behind one address the same value, so that each accepts the tokens of the others, and keep it across restarts |
| `server_send_batching` | boolean | true | Per-connection send batching over the shared listener socket. On Linux + `socket_backend => socket` with UDP_SEGMENT, coalesces outgoing packets into GSO super-datagrams; no-op on macOS / gen_udp. Set to `false` to fall back to direct `gen_udp:send/4`. |

## Observability

Server connections expose batching counters via `quic_connection:get_stats/1`:

- `batch_flushes` — number of times the per-connection batch was flushed
- `packets_coalesced` — packets that left the socket in a multi-packet flush

On `socket_backend => socket` + Linux with UDP_SEGMENT support,
`packets_coalesced / batch_flushes` is the effective coalesce ratio
(GSO super-datagrams). `quic_socket:info/1` exposes the same counters
plus `backend`, `gso_supported`, `gso_size`, `gro_enabled`, and
`max_batch_packets`.

### Crash reports

Crash reports and `sys:get_status/1` of erlang_quic processes show no
private key, PSK, traffic secret or session ticket. Status and the
process state go through `format_status/1`. The stack trace of a crash
can still carry the failing call's arguments, so when the `quic`
application starts (or QUIC distribution starts before it), erlang_quic
adds a primary logger filter, `quic_redact`. It drops the arguments of
erlang_quic stack frames in crash, terminate and supervisor reports, and
in reports from its own processes drops every frame's arguments and the
secrets in the reason and mailbox.

The filter stays out of other log events. Removing it brings back the
arguments, and with them the secrets they hold:

```erlang
logger:remove_primary_filter(quic_redact).
```

### Refused peers

A client the server refuses is logged at debug level, with the reason:
one without a certificate when `require_client_cert` is set, one whose
certificate does not verify, one your `connection_handler`,
`sni_callback` or `alpn_handler` declines. So is a client that breaks the
protocol. Any client can cause these as often as it opens handshakes, so
they stay out of your logs unless you ask for them. The connection's
owner still receives the error, `{error, {certificate_invalid, Reason}}`
for a refused certificate. To see the reports:

```erlang
logger:set_module_level([quic_connection, quic_listener], debug).
```

## Loading Certificates

### From PEM Files

```erlang
load_cert_and_key(CertFile, KeyFile) ->
    {ok, CertPem} = file:read_file(CertFile),
    {ok, KeyPem} = file:read_file(KeyFile),

    %% Decode certificate
    [{'Certificate', CertDer, _}] = public_key:pem_decode(CertPem),

    %% Decode private key
    KeyDer = case public_key:pem_decode(KeyPem) of
        [{'RSAPrivateKey', Der, not_encrypted}] ->
            public_key:der_decode('RSAPrivateKey', Der);
        [{'ECPrivateKey', Der, not_encrypted}] ->
            public_key:der_decode('ECPrivateKey', Der);
        [{'PrivateKeyInfo', Der, not_encrypted}] ->
            public_key:der_decode('PrivateKeyInfo', Der)
    end,

    {CertDer, KeyDer}.
```

### Generating Test Certificates

```bash
# Generate self-signed certificate for testing
openssl req -x509 -newkey rsa:2048 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes \
    -subj '/CN=localhost'
```

### What a certificate may be used for

A client that verifies your server checks what its certificate allows:
an Extended Key Usage must list `serverAuth`, and a Key Usage must set
`digitalSignature`. A certificate with neither extension is fine. When
you issue one from your own CA, set both:

```bash
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key \
    -out cert.pem -days 365 \
    -extfile <(printf 'extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\nsubjectAltName=DNS:localhost')
```

A server with `require_client_cert` (or `verify => true`) checks client
certificates the same way, with `clientAuth` in place of `serverAuth`.

## Connection Handling

### Using connection_handler Callback

```erlang
%% Define a connection handler
handle_connection(ConnPid, _DCID) ->
    %% The second argument is the destination connection id.
    {ok, Peer} = quic:peername(ConnPid),
    io:format("New connection from ~p~n", [Peer]),

    %% Spawn a process to handle this connection. It becomes the owner
    %% of the connection. Return {error, Reason} instead to decline the
    %% connection: the listener stops it and answers the client with
    %% CONNECTION_REFUSED.
    {ok, spawn(fun() -> connection_loop(ConnPid) end)}.

%% Start server with handler
quic:start_server(my_server, 4433, #{
    cert => Cert,
    key => Key,
    connection_handler => fun handle_connection/2
}).
```

### Following the client's address

A client can change address during a connection, when its NAT gives it
another port or when it moves to another network. If you log the address,
or limit requests by it, read it once and let the connection tell you when
it changes, instead of calling `quic:peername/1` for each request.

1. Start the listener with `notify_peer_address => true`.
2. Read the address when you take the connection.
3. Replace it on each `peer_address_changed`.

```erlang
connection_loop(Conn, Peer) ->
    receive
        {quic, Conn, {peer_address_changed, _Old, New}} ->
            connection_loop(Conn, New);
        {quic, Conn, {stream_data, StreamId, Data, Fin}} ->
            handle_data(Conn, Peer, StreamId, Data, Fin),
            connection_loop(Conn, Peer);
        {quic, Conn, {closed, _Reason}} ->
            ok
    end.
```

- The message comes before the stream data and datagrams that arrived with
  the move.
- The address is where the connection sends, as `quic:peername/1` says. Data
  can come from another address without a message: a late packet from the old
  one, or a move the server cannot follow yet because it has no unused
  connection ID for the new path.
- The new address may not be validated yet: someone who can copy the
  client's packets can make it appear for a moment (RFC 9000 Section 9.3.2).
  When it does not validate you get a second message, back to the old
  address. Do not use the address alone to grant access.
- An owner with more than `max_owner_queue` messages waiting is told once it
  has caught up, of the latest address only. Until then it can read data from
  the new address first.
- `path_changed` is another message, sent without the option once a move to
  another IP address is validated. It is skipped while the owner is over
  `max_owner_queue`.

### Choosing the owner by ALPN

Use `alpn_handler` when one listener serves several protocols on one
port. It is called in the connection process once the ClientHello has
negotiated an ALPN, before any stream data can arrive, and the pid it
returns becomes the connection's owner.

```erlang
quic:start_server(my_server, 4433, #{
    cert => Cert,
    key => Key,
    alpn => [<<"h3">>, <<"myproto">>],
    alpn_handler => fun
        (Conn, <<"h3">>) ->
            quic_h3:accept(Conn, #{handler => fun my_http:handle/5, owner => Router});
        (Conn, <<"myproto">>) ->
            {ok, spawn(fun() -> myproto:loop(Conn) end)}
    end
}).
```

- Return `{ok, Pid}`. Anything else, or an exception, fails the handshake
  with `handshake_failure`.
- Return quickly and do not call the connection synchronously: the hook
  runs inside the handshake.
- A ClientHello with no ALPN in common is refused with
  `no_application_protocol` before the hook runs.
- For HTTP/3, `quic_h3:accept/2` starts the HTTP/3 process; see
  [HTTP3.md](HTTP3.md#accept2) for the listener options it needs.

When a `connection_handler` already started the owner, use the
3-argument form: it also gets the current owner, the one
`connection_handler` returned (or the listener without one), so you can
tell it the ALPN and keep it.

```erlang
alpn_handler => fun(Conn, Alpn, Owner) ->
    Owner ! {alpn, Conn, Alpn},
    {ok, Owner}
end
```

### Manual Connection Handling

```erlang
%% Get all active connections
{ok, Connections} = quic:get_server_connections(my_server).

%% Each connection is a pid that can be used with quic API
[ConnPid | _] = Connections,
{ok, StreamId} = quic:open_stream(ConnPid),
ok = quic:send_data(ConnPid, StreamId, <<"Hello">>, true).
```

## Message Handling

The connection owner process receives these messages:

```erlang
receive
    %% Connection established
    {quic, ConnRef, {connected, Info}} ->
        handle_connected(ConnRef, Info);

    %% New stream opened by peer
    {quic, ConnRef, {stream_opened, StreamId}} ->
        handle_stream_opened(ConnRef, StreamId);

    %% Data received on stream
    {quic, ConnRef, {stream_data, StreamId, Data, Fin}} ->
        handle_data(ConnRef, StreamId, Data, Fin);

    %% Stream reset by peer
    {quic, ConnRef, {stream_reset, StreamId, ErrorCode}} ->
        handle_reset(ConnRef, StreamId, ErrorCode);

    %% Datagram received (RFC 9221)
    {quic, ConnRef, {datagram, Data}} ->
        handle_datagram(ConnRef, Data);

    %% Connection closed. `path_validation_failed' when the client changed
    %% address during the handshake and answered from none
    {quic, ConnRef, {closed, Reason}} ->
        handle_closed(ConnRef, Reason)
end.
```

## Server Pool for High Concurrency

```erlang
%% Start a server pool with multiple listener processes
{ok, _} = quic:start_server(high_perf_server, 4433, #{
    cert => Cert,
    key => Key,
    pool_size => erlang:system_info(schedulers),  % One per scheduler
    alpn => [<<"h3">>]
}).
```

## Load Balancer Integration (draft-ietf-quic-load-balancers-22)

```erlang
%% Configure QUIC-LB for load balancer routing
LBConfig = #{
    server_id => <<1, 2, 3, 4>>,        % Unique server identifier
    algorithm => encrypted,              % plaintext | encrypted
    key => crypto:strong_rand_bytes(16), % Encryption key (not for plaintext)
    config_rotation => 0                 % Config rotation bits (0-6)
},

{ok, _} = quic:start_server(lb_server, 4433, #{
    cert => Cert,
    key => Key,
    lb_config => LBConfig
}).
```

Notes:

- `plaintext` puts the server ID in the CID as is. `encrypted` needs a
  16-byte `key` and produces the CIDs a draft-22 load balancer decodes
  with the same key.
- `server_id` and `nonce_len` (default 4, at least 4) add up to 19 bytes
  or less. The CID is one byte longer than their sum.
- `stream_cipher` and `block_cipher`, from earlier drafts, are refused:
  the server does not start and returns
  `{error, {invalid_lb_config, {unsupported_lb_algorithm, Algorithm}}}`.
- `quic_lb:decode_server_id/2` takes the same configuration and returns
  the server ID of a CID, for a load balancer written in Erlang.

## Connection Migration (RFC 9000 Section 9)

The server automatically handles connection migration when clients change
their network addresses (e.g., WiFi to cellular, NAT rebinding).

**Key concept: The server address stays the same.**

Migration means the *client's address* changed, not the server's. The server
receives packets from a new source address but continues listening on the
same port:

```
BEFORE: Client {192.168.1.10:54321} ───> Server {203.0.113.50:4433}

AFTER:  Client {10.0.0.5:62000} ───────> Server {203.0.113.50:4433}
               ▲                                (same server!)
               └── Client's address changed (NAT rebind or network switch)
```

### How It Works

When the server receives a packet from an address different from the current
`remote_addr`, it:

1. **Detects the change type:**
   - **NAT rebinding**: Same IP, different port (common with NAT timeouts)
   - **Active migration**: Different IP address (network change)

2. **Validates the new path** by sending PATH_CHALLENGE:

```
Server state machine:

  idle ──────────────────────────────────────────────────────┐
    │                                                        │
    │ packet from new address                                │
    ▼                                                        │
  validating_peer ───────────────────────────────────────────┤
    │                                                        │
    │ PATH_RESPONSE received          │ timeout (3*PTO)     │
    │ (matching challenge)            │ retry up to 3x      │
    ▼                                 ▼                      │
  complete_migration()            back to the last address ──┘
    │
    │ - Reset congestion control
    │ - Reset loss detection
    │ - Reset PMTU to 1200
    │ - Retire the old path's CID
    ▼
  idle (new path active)
```

3. **Completes migration** if PATH_RESPONSE matches:
   - Updates `remote_addr` to the new address
   - Resets congestion control (new path may have different RTT/bandwidth)
   - Resets PMTU discovery (new path may have different MTU)
   - Retires the connection ID of the old path. The new path has its own since
     its first packet, unless a NAT moved the client

### Preferred Address

Servers can advertise a preferred address for clients to migrate to:

```erlang
%% Server advertises preferred address in transport params
{ok, _} = quic:start_server(my_server, 4433, #{
    cert => Cert,
    key => Key,
    %% Client will validate and migrate to this address
    preferred_ipv4 => {{203, 0, 113, 10}, 4434},
    preferred_ipv6 => {{16#2001, 16#db8, 0, 0, 0, 0, 0, 1}, 4434}
}).

%% Client automatically validates and migrates to preferred address
%% after receiving server's transport parameters
```

Use another port than the listener's, as above, or bind the listener to one
address. A listener on all addresses that shares its port with the preferred
address cannot tell the two apart, so the server does not notice that the client
moved.

### Disabling Migration

To disable active migration (e.g., for load balancer compatibility):

```erlang
%% Advertise disable_active_migration in transport params
{ok, _} = quic:start_server(my_server, 4433, #{
    cert => Cert,
    key => Key,
    disable_active_migration => true
}).

%% Clients will receive {error, migration_disabled} if they call migrate/1
%% Server will still handle NAT rebinding (port-only changes)
```

### State Tracking

The server tracks migration state in the connection record:

| Field | Description |
|-------|-------------|
| `migration_state` | `idle`, `validating_peer`, or `no_dcid`: back at the last validated address, and waiting for the client to give a connection ID to send there with |
| `pending_peer_validation` | Path being validated |
| `path_validation_timer` | Timer reference (3 * PTO timeout) |
| `peer_disable_migration` | Peer's transport param setting |
| `current_path` | Active path with dcid, bytes_sent/received |

## Best Practices

### 1. Certificate Management

- Use proper CA-signed certificates in production
- Implement certificate rotation before expiry
- Store private keys securely (consider HSM for production)

### 2. Resource Limits

```erlang
%% Set appropriate limits to prevent resource exhaustion
#{
    max_streams_bidi => 100,       % Limit concurrent streams
    max_streams_uni => 100,
    max_data => 10 * 1024 * 1024,                % 10 MB connection limit
    max_stream_data_bidi_local => 1024 * 1024,   % 1 MB per stream we open
    max_stream_data_bidi_remote => 1024 * 1024,  % 1 MB per peer-opened stream
    max_stream_data_uni => 1024 * 1024,          % 1 MB per uni stream
    idle_timeout => 30000           % Close idle connections
}
```

### 3. Connection Supervision

```erlang
%% Embed server in your supervision tree
init([]) ->
    ServerSpec = quic:server_spec(my_server, 4433, #{
        cert => get_cert(),
        key => get_key(),
        alpn => [<<"myproto">>]
    }),

    {ok, {{one_for_one, 10, 60}, [ServerSpec]}}.
```

### 4. Graceful Shutdown

```erlang
%% Stop server gracefully (allows draining)
ok = quic:stop_server(my_server).

%% Close individual connections
ok = quic:close(ConnRef, normal).
```

### 5. Monitoring

```erlang
%% Get server information
{ok, Info} = quic:get_server_info(my_server).
%% Info = #{pid => Pid, port => Port, opts => Opts}

%% List all active servers
Servers = quic:which_servers().

%% Get connection statistics
{ok, Stats} = quic:get_stats(ConnRef).
%% Stats = #{packets_sent => N, packets_received => N, ...}
```

### 6. Enable QLOG for Debugging

```erlang
%% Enable QLOG tracing for debugging
#{
    qlog => #{
        enabled => true,
        dir => "/var/log/quic/qlog",
        events => all  % or specific: [packet_sent, packet_received]
    }
}
```

## Example: Echo Server

```erlang
-module(echo_server).
-export([start/1, stop/0]).

start(Port) ->
    {ok, CertPem} = file:read_file("cert.pem"),
    {ok, KeyPem} = file:read_file("key.pem"),
    [{'Certificate', Cert, _}] = public_key:pem_decode(CertPem),
    [{'RSAPrivateKey', KeyDer, _}] = public_key:pem_decode(KeyPem),
    Key = public_key:der_decode('RSAPrivateKey', KeyDer),

    quic:start_server(echo, Port, #{
        cert => Cert,
        key => Key,
        alpn => [<<"echo">>],
        connection_handler => fun handle_connection/2
    }).

stop() ->
    quic:stop_server(echo).

handle_connection(ConnPid, _DCID) ->
    {ok, spawn(fun() -> echo_loop(ConnPid) end)}.

echo_loop(ConnPid) ->
    receive
        {quic, _, {stream_data, StreamId, Data, Fin}} ->
            %% Echo data back
            quic:send_data(ConnPid, StreamId, Data, Fin),
            echo_loop(ConnPid);
        {quic, _, {closed, _}} ->
            ok
    end.
```

## Troubleshooting

### Server Won't Start

1. Check certificate/key format (must be DER-encoded or properly decoded)
2. Verify port is available: `netstat -an | grep <port>`
3. Check for proper permissions on low ports (<1024)

### Connections Dropping

1. Check `idle_timeout` setting
2. Enable keep-alive: `keep_alive_interval => 15000`
3. Review flow control limits

### Performance Issues

1. Increase `pool_size` for high connection counts
2. Tune `max_streams_*` limits
3. Consider enabling BBR congestion control (if available)
4. Use QLOG to identify bottlenecks
5. Check UDP buffer sizes (see Performance Tuning below)

## Performance Tuning

### UDP Buffer Sizing

QUIC performance depends heavily on UDP socket buffer sizes. By default, erlang_quic requests 7MB buffers (matching quic-go, quiche, lsquic). Undersized buffers can reduce throughput by 40%+.

**Check actual buffer sizes:**
```erlang
%% After starting a server
{ok, Socket} = gen_udp:open(0, [{recbuf, 7340032}, {sndbuf, 7340032}]),
{ok, Opts} = inet:getopts(Socket, [recbuf, sndbuf]),
io:format("Actual buffers: ~p~n", [Opts]).
```

**Linux: Increase system limits**
```bash
# Check current limits
sysctl net.core.rmem_max
sysctl net.core.wmem_max

# Increase to 7MB (requires root)
sudo sysctl -w net.core.rmem_max=7340032
sudo sysctl -w net.core.wmem_max=7340032

# Make persistent in /etc/sysctl.conf
echo "net.core.rmem_max=7340032" | sudo tee -a /etc/sysctl.conf
echo "net.core.wmem_max=7340032" | sudo tee -a /etc/sysctl.conf
```

**macOS: System limits**
macOS typically caps UDP buffers at 2-4MB. While lower than Linux, this is still much better than the ~128KB defaults.

**Custom buffer sizes:**
```erlang
%% Server with custom buffers
quic:start_server(my_server, 4433, #{
    cert => Cert,
    key => Key,
    recbuf => 4194304,  % 4MB
    sndbuf => 4194304
}).

%% Client with custom buffers
quic:connect("example.com", 4433, #{
    recbuf => 4194304,
    sndbuf => 4194304
}).
```

**Benchmark buffer impact:**
```erlang
%% Compare different buffer sizes
quic_throughput_bench:compare_buffer_sizes().
```
