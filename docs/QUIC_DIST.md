# QUIC Distribution for Erlang

This document describes `quic_dist`, the Erlang distribution protocol implementation over QUIC.

## Overview

`quic_dist` enables Erlang nodes to communicate using QUIC (RFC 9000) as the transport layer instead of TCP. This provides several advantages:

- **TLS 1.3 built-in**: All connections are encrypted by default
- **Connection migration**: Seamless handling of IP address changes
- **No head-of-line blocking**: Multiple streams allow parallel message delivery
- **Stream prioritization**: Control messages get higher priority than data
- **QUIC-level liveness**: Transport activity proves peer is alive (no tick blocking)

## Quick Start

### Prerequisites

1. Erlang/OTP 27 or later
2. TLS certificates (self-signed for testing, CA-signed for production)

### Generate Test Certificates

```bash
openssl req -x509 -newkey rsa:2048 \
    -keyout key.pem -out cert.pem \
    -days 365 -nodes -subj '/CN=localhost'
```

A node uses its certificate both to accept connections and to open
them, so with `verify_peer` the certificate must work for a TLS server
and a TLS client. Give it no Extended Key Usage, or list both purposes,
and keep `digitalSignature` if it has a Key Usage:

```bash
openssl x509 -req -in node.csr -CA ca.pem -CAkey ca.key \
    -out cert.pem -days 365 \
    -extfile <(printf 'extendedKeyUsage=serverAuth,clientAuth\nkeyUsage=digitalSignature')
```

A certificate listing only `serverAuth` lets a node accept connections
but not open them: its peers refuse it as a client.

### Configuration

Create `sys.config`:

```erlang
[
    {quic, [
        {dist, [
            {cert_file, "/path/to/cert.pem"},
            {key_file, "/path/to/key.pem"},
            {verify, verify_none},  % Use verify_peer in production
            {discovery_module, quic_discovery_static},
            {nodes, [
                {'node1@host1', {"192.168.1.1", 4433}},
                {'node2@host2', {"192.168.1.2", 4433}}
            ]}
        ]},
        {dist_port, 4433}
    ]}
].
```

### Starting a Node

```bash
erl -name node1@host1 \
    -proto_dist quic \
    -epmd_module quic_epmd \
    -start_epmd false \
    -quic_dist_port 4433 \
    -config sys.config \
    -pa _build/default/lib/quic/ebin -pa _build/default/lib/idna/ebin
```

### Connecting Nodes

From the Erlang shell:

```erlang
%% On node1
net_adm:ping('node2@host2').
%% => pong

%% Check connected nodes
nodes().
%% => ['node2@host2']
```

### Debugging a Running Node

`erl_call` only speaks `inet_tcp_dist`, so it cannot attach to a node
running with `-proto_dist quic`. Two replacements work over QUIC:

**Interactive remote shell** — same as `erl_call -i`:

```bash
erl -name debug@host \
    -proto_dist quic -epmd_module quic_epmd -start_epmd false \
    -quic_dist_cert /path/to/cert.pem \
    -quic_dist_key  /path/to/key.pem \
    -setcookie <cookie> \
    -config sys.config \
    -pa _build/default/lib/quic/ebin -pa _build/default/lib/idna/ebin \
    -remsh node1@host1
```

**One-shot RPC** — same role as `erl_call -a`. The hex package ships
`priv/bin/quic_call.sh`:

```bash
SCRIPT="$(erl -noshell -eval \
    'io:format("~s",[filename:join([code:priv_dir(quic),"bin","quic_call.sh"])]),halt().')"

"$SCRIPT" -c <cookie> -C sys.config \
    node1@host1 erlang memory '[]'
```

The script auto-parses `cert_file` and `key_file` from the `sys.config`
you pass via `-C`; pass `--cert` / `--key` directly to override. Output
is the Erlang term as printed by `io:format("~p~n", [Result])`. Before
halting, the probe asks the target to disconnect it (an RPC of
`erlang:disconnect_node/1` against the probe's own name) so the target
reaps the hidden-node entry synchronously rather than waiting on the
QUIC idle timeout. See `quic_call.sh -h` for the full flag list.

### PSK-only authentication

For closed clusters where running a CA is overkill, dist can
authenticate via TLS 1.3 external PSK ([RFC 9846 §4.3.11][rfc9846])
instead of X.509 certs. Configure `psks` and/or `psk_callback` on
the listener side and `external_psk` on the dialer side.

[rfc9846]: https://www.rfc-editor.org/rfc/rfc9846#section-4.3.11

```erlang
%% sys.config: every node has the same shared secret
[
    {quic, [
        {dist, [
            {psks, #{<<"cluster">> => <<"32-byte-shared-secret-...">>}},
            {external_psk, {<<"cluster">>, <<"32-byte-shared-secret-...">>}},
            {verify, verify_none},
            {discovery_module, quic_discovery_static},
            {nodes, [
                {'node1@host1', {"192.168.1.1", 4433}},
                {'node2@host2', {"192.168.1.2", 4433}}
            ]}
        ]}
    ]}
].
```

`psks` is a `#{Identity => Secret}` map; both keys and values must
be binaries. `psk_callback` accepts a literal `fun/1`, a
`{Module, Function}` tuple, or a `"Module:Function"` string from
`vm.args`. `external_psk` accepts `{Id, Secret}` (defaults to
`psk_dhe_ke`) or `{Id, Secret, Modes}`.

`cert_file` / `key_file` may be omitted entirely; a PSK-only
listener registers without an X.509 chain. Cert and PSK may also
coexist, in which case the per-handshake selection rules in
[PSK.md](PSK.md#mixed-cert--psk-servers) apply.

For per-peer overrides (e.g., different identity for different
target nodes), use `quic_dist:set_connect_options/2`:

```erlang
ok = quic_dist:set_connect_options(
    'node2@host2',
    #{external_psk => {<<"per-peer-id">>, <<"per-peer-secret-...">>}}
).
```

Full guide: [PSK.md](PSK.md).

## Architecture

### Module Overview

| Module | Description |
|--------|-------------|
| `quic_dist` | Distribution protocol callbacks for `net_kernel` |
| `quic_dist_controller` | Per-connection state machine (gen_statem) |
| `quic_dist_sup` | Supervisor for distribution components |
| `quic_dist_tickets` | Session ticket storage, not used yet |
| `quic_epmd` | EPMD replacement for node discovery |
| `quic_discovery` | Discovery behaviour definition |
| `quic_discovery_static` | Static node configuration |
| `quic_discovery_dns` | DNS SRV-based discovery |

### Stream Layout

QUIC distribution uses multiple streams for different purposes:

| Stream | Type | Urgency | Purpose |
|--------|------|---------|---------|
| 0 | Bidirectional | 0 (highest) | Control: handshake, tick, link/monitor signals |
| 4, 8, 12 ... 64 | Bidirectional | 4-6 | Data: distribution messages (16 streams) |

The control stream (stream 0) has the highest priority (urgency 0), ensuring that:
- Handshake messages are delivered promptly
- Tick frames go out ahead of queued distribution data
- Critical signals are not blocked by bulk data transfers

Urgency orders streams; it does not let them past the congestion window.
Ticks wait for the window like any other packet (RFC 9002 Section 7), and
liveness counts every QUIC packet received, so a full window does not
cause a false `net_tick_timeout`.

### User Streams API

QUIC distribution supports user-accessible streams, allowing applications to open bidirectional streams over existing distribution connections. This leverages QUIC's multiplexing while keeping distribution traffic separate.

#### Stream ID Allocation

QUIC stream IDs encode the initiator in bit 0:
- Even IDs (0, 4, 8...): Client-initiated bidirectional
- Odd IDs (1, 5, 9...): Server-initiated bidirectional

Distribution reserves low stream IDs. With `?QUIC_DIST_DATA_STREAMS` at 16:
- Stream 0: Control (handshake, ticks)
- Streams 4, 8, 12 ... 64: Client data (16 streams)
- Streams 1, 5, 9 ... 61: Server data (16 streams)

User streams start at:
- Client-initiated: StreamId >= 68 (first available: 68, 72, 76...)
- Server-initiated: StreamId >= 65 (first available: 65, 69, 73...)

Both thresholds are derived from the stream count by
`USER_STREAM_THRESHOLD_CLIENT` and `USER_STREAM_THRESHOLD_SERVER` in
`include/quic_dist.hrl`, so changing `?QUIC_DIST_DATA_STREAMS` moves them.

#### API Reference

**Opening and Closing Streams**

```erlang
%% Open a bidirectional stream to a connected node
{ok, StreamRef} = quic_dist:open_stream(Node).

%% Open with priority (16-255, lower = higher priority)
{ok, StreamRef} = quic_dist:open_stream(Node, [{priority, 64}]).

%% Close a stream gracefully (sends FIN)
ok = quic_dist:close_stream(StreamRef).

%% Reset a stream immediately (notifies peer)
ok = quic_dist:reset_stream(StreamRef).
ok = quic_dist:reset_stream(StreamRef, ErrorCode).
```

**Sending Data**

```erlang
%% Send data on a user stream
ok = quic_dist:send(StreamRef, <<"Hello">>).

%% Send data with FIN flag (marks end of stream)
ok = quic_dist:send(StreamRef, <<"World">>, true).
```

**Receiving Streams**

Register as an acceptor to receive incoming streams. Incoming streams are assigned to acceptors via round-robin:

```erlang
%% Join acceptor pool for a node
ok = quic_dist:accept_streams(Node).

%% Leave acceptor pool
ok = quic_dist:stop_accepting(Node).

%% Transfer stream ownership to another process
ok = quic_dist:controlling_process(StreamRef, NewOwner).
```

**Listing Streams**

```erlang
%% List all user streams
Streams = quic_dist:list_streams().

%% List user streams for a specific node
Streams = quic_dist:list_streams(Node).
```

Returns a list of maps:
```erlang
#{ref => StreamRef,
  node => 'node@host',
  stream_id => 20,
  owner => <0.123.0>,
  priority => 128,
  recv_fin => false,
  send_fin => false}
```

#### Messages to Owner

Stream owners receive the following messages:

```erlang
%% Data received (Fin=true means end of stream from peer)
{quic_dist_stream, StreamRef, {data, Data :: binary(), Fin :: boolean()}}

%% Stream was reset by peer
{quic_dist_stream, StreamRef, {reset, ErrorCode :: non_neg_integer()}}

%% Stream fully closed (both sides sent FIN)
{quic_dist_stream, StreamRef, closed}
```

#### Priority

User streams have priority range 16-255 (lower = higher priority). Distribution reserves priority 0-15 for internal use:
- Priority 0: Control stream (highest)
- Priority 1-15: Distribution data streams
- Priority 16-255: User streams (default: 128)

#### Example: Request/Response

```erlang
%% Node A: Send request
{ok, Stream} = quic_dist:open_stream('nodeB@host'),
ok = quic_dist:send(Stream, <<"GET /data">>, true),
receive
    {quic_dist_stream, Stream, {data, Response, true}} ->
        io:format("Response: ~p~n", [Response])
end.

%% Node B: Accept and respond
ok = quic_dist:accept_streams('nodeA@host'),
receive
    {quic_dist_stream, Stream, {data, Request, true}} ->
        Response = handle_request(Request),
        quic_dist:send(Stream, Response, true)
end.
```

#### Example: Acceptor Pool

```erlang
%% Start multiple acceptors for load distribution
start_acceptor_pool(Node, N) ->
    [spawn(fun() -> acceptor_loop(Node) end) || _ <- lists:seq(1, N)].

acceptor_loop(Node) ->
    ok = quic_dist:accept_streams(Node),
    receive
        {quic_dist_stream, Stream, {data, Data, Fin}} ->
            handle_request(Stream, Data, Fin),
            acceptor_loop(Node)
    end.
```

#### Error Handling

When no acceptor is available for an incoming stream, the stream is immediately reset with error code `0x100` (`STREAM_REFUSED`). The peer's owner receives:

```erlang
{quic_dist_stream, StreamRef, {reset, 16#100}}
```

### Message Framing

During handshake (stream 0, `erlang-dist-2` or default `framed` mode):
```
+--------+--------+------------------+
| Length (16-bit) | Handshake Data   |
+--------+--------+------------------+
```

Post-handshake (data streams):
```
+--------+--------+--------+--------+------------------+
|        Length (32-bit)            | Distribution Msg |
+--------+--------+--------+--------+------------------+
```

ALPN selects the stream-0 handshake framing mode: `erlang-dist-2` uses
the 16-bit length prefix (`{packet, 2}`) and sends QUIC PING frames for
handshaking ticks. See [Handshake Framing and Rolling Upgrades](#handshake-framing-and-rolling-upgrades)
below for upgrading clusters from `<= 3.6.2`.

## Module Internals

### quic_dist

The main distribution protocol module implementing callbacks required by `net_kernel`:

- `listen/1,2` - Start QUIC listener for incoming connections
- `accept/1` - Accept incoming distribution connections
- `accept_connection/5` - Complete connection acceptance with handshake
- `setup/5` - Initiate outgoing connection to remote node
- `close/1` - Close distribution connection
- `select/1` - Check if module handles given node name
- `address/0` - Return local address information

### quic_dist_controller

A `gen_statem` managing a single distribution connection. States:

1. **init_state** - Initial state, waiting for connection setup
2. **handshaking** - TLS/distribution handshake in progress
3. **connected** - Fully connected, handling distribution traffic

Key responsibilities:
- Stream management (control + data streams)
- Message framing and delivery
- Tick handling for liveness detection
- Backpressure management
- Statistics tracking for `net_kernel`
- Connection migration logging

### Connection Migration Logging

When a QUIC connection migrates to a new network path (e.g., IP address change due to network switch), the controller logs the event:

```
=INFO REPORT====
    what: connection_migrated
    node: 'node@host'
    old_path: {192.168.1.10, 54321}
    new_path: {10.0.0.5, 62000}
```

This helps operators debug connectivity issues. Note that NAT rebinding (same IP, different port) is not logged as it represents minor network changes.

### Liveness Detection

QUIC distribution uses transport-level packet counts for liveness detection instead of relying solely on application-level tick frames:

```
net_kernel                quic_dist_controller              quic_connection
    |                            |                                |
    |------ getstat ------------>|                                |
    |                            |------ get_stats -------------->|
    |                            |<----- {ok, packets_recv/sent} -|
    |<----- {ok, recv, send} ----|                                |
```

**Why this matters:**
- Application tick frames (`<<0:32>>`) are subject to QUIC flow control
- Under heavy load, ticks can be blocked, causing false `net_tick_timeout`
- QUIC packets (ACKs, PINGs, data) always flow at the transport level
- Any received QUIC packet proves the peer is alive

The controller also sends QUIC PING frames on tick, which:
- Elicit ACK responses from the peer
- Ensure transport activity even when streams are blocked
- Wait for the congestion window like any packet; when it stays full,
  the next PTO probe carries them

### Backpressure

The controller implements backpressure to prevent overwhelming the QUIC connection:

1. **Send queue monitoring** - Tracks bytes queued for sending
2. **Congestion detection** - Checks if queue exceeds cwnd threshold
3. **Retry mechanism** - Backs off and retries when congested
4. **Tick handling** - Pending ticks retry aggressively (10ms interval)

Configuration options (in `quic_dist.hrl`):
```erlang
-define(DEFAULT_MAX_PULL_PER_NOTIFICATION, 16).
-define(DEFAULT_BACKPRESSURE_RETRY_MS, 10).
```

### Input Handler

A dedicated process handles incoming distribution data:

```erlang
input_handler_loop(DHandle, Controller, ConnRef, ControlStream) ->
    receive
        {quic, ConnRef, {stream_data, StreamId, Data, _Fin}} ->
            %% Batch process messages to prevent blocking
            deliver_to_vm(DHandle, Data),
            input_handler_loop(...)
    end.
```

The input handler:
- Runs in a separate process to avoid blocking the controller
- Batches message delivery (32 messages per batch)
- Filters control stream data (handled by controller)

## Configuration Reference

### TLS Settings

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `cert_file` | string | - | Path to PEM certificate file |
| `key_file` | string | - | Path to PEM private key file |
| `cacert_file` | string | - | Path to a PEM file of CA certificates (for verify_peer) |
| `cert` | binary | - | DER-encoded certificate (alternative to file) |
| `key` | term | - | Private key term (alternative to file) |
| `cacert` | binary \| [binary] | - | DER-encoded CA certificates (alternative to `cacert_file`) |
| `verify` | atom | `verify_none` | `verify_peer`: each node presents its certificate and checks the other's against the CA and the host part of its node name, as described below this table. `verify_none`: no certificate check |

The CA applies whichever way the certificate is given: `cacert` and
`cacert_file` can each go with `cert`/`key` or `cert_file`/`key_file`,
and when both are set both are trusted. With `verify_peer` a listener
needs a CA: without one, it does not start and `listen` returns
`{error, client_auth_needs_cacerts}`.

The host part is checked against the DNS names and IP addresses in the
certificate's subjectAltName, never its common name. The dialing node
checks the certificate of the node it dials during the TLS handshake.
The accepting node checks the dialing node's certificate when that node
announces its name in the distribution handshake, and refuses it before
it is marked pending or up; the refusal is logged at debug level as
`dist_cert_host_mismatch`.

A node that asks for a dynamic node name (`-name undefined`, and
`erl -remsh` without a name flag) sends the host it wants in that name,
and its certificate is checked against that host in the same way. Such
a tool needs a certificate that names the host it runs on. `erl -remsh`
without a name flag uses the short host name, so that is the name its
certificate has to carry.

A dialing node without a certificate is refused. On a listener that has
a certificate, `verify_peer` and PSKs, that includes a node dialing
with a PSK, since a PSK handshake carries no certificate.

### Boot Flags and Malformed Settings

You can give `cert`, `key`, `cacert`, `verify`, `auth_callback`,
`auth_handshake_timeout`, `register_with_epmd`, `psk_callback` and
`handshake_framing` on the command line, either one per flag or several
pairs in one:

```bash
erl ... -quic_dist_verify verify_peer -quic_dist_cacert /path/to/ca.pem
erl ... -quic_dist verify verify_peer cacert /path/to/ca.pem
erl ... -quic_dist_handshake_framing legacy_compat
```

A boot flag wins over the application environment. A setting given
more than once, in either form, a `-quic_dist` key quic_dist does not
know, and a malformed value (a `verify` other than `verify_peer` or
`verify_none`, a `handshake_framing` other than `framed`,
`legacy_compat` or `strict`, a callback that is not `Mod:Fun`,
`{Mod, Fun}` or a fun of the right arity, a `cacert` that is not DER,
a certificate without its key) all fail `listen` with
`{error, {bad_config, Reason}}` and connection setup with exit reason
`{bad_config, Reason}`, instead of falling back to a default.

### Handshake Framing and Rolling Upgrades

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `handshake_framing` | `framed` \| `legacy_compat` \| `strict` | `framed` | Controls ALPN advertisement and stream-0 handshake framing |

- `framed` (default): offers and accepts `[<<"erlang-dist-2">>, <<"erlang-dist">>]`,
  using 16-bit length-prefixed framing (`{packet, 2}`) and QUIC PING
  handshaking ticks on both ALPNs. Stays compatible with 3.7.0 while
  upgrading newer pairs to `erlang-dist-2`. If an unframed `<= 3.6.2`
  peer connects and sends raw `$N`/`$n` bytes on stream 0, the
  controller closes the connection immediately and logs
  `dist_legacy_unframed_peer` instead of stalling until `net_setuptime`.
- `legacy_compat`: offers and accepts `[<<"erlang-dist-2">>, <<"erlang-dist">>]`.
  Connections that negotiate `erlang-dist-2` use `{packet, 2}` framing
  and QUIC PING handshaking ticks; connections that fall back to
  `erlang-dist` use the legacy unframed stream 0 and `<<0:32>>`
  handshaking ticks in both directions, delimiting coalesced and
  fragmented OTP handshake messages by the `dist_util` wire grammar
  (and stripping `<<0:32>>` ticks only at message boundaries), and log
  `dist_legacy_handshake_framing`.
- `strict`: offers and accepts `[<<"erlang-dist-2">>]` only. Peers that
  only support `erlang-dist` are rejected during TLS ALPN negotiation.

To perform a zero-downtime rolling upgrade of a cluster running
`<= 3.6.2`:

1. Upgrade nodes one by one with `{handshake_framing, legacy_compat}`
   (or `-quic_dist_handshake_framing legacy_compat`). Upgraded nodes
   automatically negotiate `erlang-dist-2` with each other while
   remaining interoperable with `<= 3.6.2` nodes over `erlang-dist`.
2. Once every node is upgraded and `dist_legacy_handshake_framing`
   warnings stop appearing, remove `legacy_compat` (returning to the
   default `framed` mode) or set `{handshake_framing, strict}` to lock
   the cluster to `erlang-dist-2`.

### Discovery Settings

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `discovery_module` | atom | `quic_discovery_static` | Discovery backend module |
| `nodes` | list | `[]` | Static node list for `quic_discovery_static` |
| `dns_domain` | string | - | Domain for `quic_discovery_dns` |
| `dns_ttl` | integer | 30 | DNS cache TTL in seconds |

### Performance Settings

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `keep_alive_interval` | integer/atom | `disabled` | Keep-alive PING interval (ms), or `auto` for half idle timeout |
| `idle_timeout` | integer | 30000 | Connection idle timeout (ms); the handshake must also complete within it |
| `max_data` | integer | 786432 | Connection flow control limit (bytes) |
| `max_stream_data_bidi_local` | integer | 524288 | Stream flow control limit, streams we open (bytes) |
| `max_stream_data_bidi_remote` | integer | 524288 | Stream flow control limit, peer-opened streams (bytes) |
| `max_stream_data_uni` | integer | 524288 | Stream flow control limit, unidirectional (bytes) |
| `max_connections` | integer \| `infinity` | 1024 | Connections the distribution listener accepts at once; a positive integer or `infinity`, anything else fails `listen` with `{bad_config, {max_connections, Value}}`. At the limit, a new connection replaces the one that has waited longest in the distribution handshake; connected nodes keep their place |

### Listen Address

A node listens on all the addresses of its host. When the host has several,
the node may answer from another address than the one it was dialed on, and
the dialing node drops that answer (RFC 9000 Section 9). Bind the node to the
address the others use with the `kernel` setting TCP distribution has too:

```bash
erl -proto_dist quic -kernel inet_dist_use_interface '{192,168,1,10}' ...
```

### Extension Hooks

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `auth_callback` | `{Mod,Fun}` \| `fun/3` | `undefined` | Optional auth handshake run after the QUIC handshake but before `dist_util`; returning `{ok, {authenticated_node, Node}}` binds the connection to `Node` |
| `auth_handshake_timeout` | integer | 10000 | Deadline (ms) for the QUIC handshake to complete before the callback runs; also passed to the callback |
| `register_with_epmd` | boolean | `false` | When `true`, register the listening port via the configured `epmd_module` so external tooling (e.g. `epmd -names`) can resolve it |

#### `auth_callback`

The callback runs on both sides with the freshly-established QUIC
connection pid:

```erlang
authenticate(Conn, Side :: client | server, Timeout) ->
    {ok, Info :: term()} | {error, Reason :: term()}.
```

`{error, Reason}` refuses the connection and closes it; the peer's
`net_kernel:connect_node/1` returns `false`. Use connection-level
checks: peer certificate, ALPN, transport parameters, PSK identity.
Do not open a stream: stream ids are assigned in open order and both
sides assume the control stream is stream 0, so an extra stream opened
during authentication shifts every stream after it. See the
`quic_dist_auth` behaviour module.

To bind the connection to the node your callback authenticated, return
`{ok, {authenticated_node, Node}}` with `Node` an atom:

```erlang
authenticate(Conn, _Side, _Timeout) ->
    case verify_peer_key(Conn) of
        {ok, Node} -> {ok, {authenticated_node, Node}};
        {error, _} = Err -> Err
    end.
```

quic_dist then refuses the connection unless the peer's dist node name
is `Node`. On the server it checks the name the peer announces in the
dist handshake, before the peer is marked pending or up, so it never
shows in `nodes()` under another name; a peer asking for a dynamic name
is refused too. The mismatch is logged at debug level as
`dist_auth_identity_mismatch`, like every other refusal.
On the client it checks that `Node` is the node being dialed, and
`net_kernel:connect_node/1` returns `false` otherwise. Any other
`{ok, Info}` admits the peer without the check.

With `verify_peer` a node your callback named is held to that name and
its certificate to the CA only: on the accepting side the name replaces
the check of the certificate against the host part of the node name,
so the callback can take the node name from any field of the
certificate. Any other `{ok, Info}` leaves that check in place.

On the server the callback runs in the dist controller, which owns the
connection from the first packet; the acceptor is notified only once
the callback admits the peer. On the client it runs in the setup
process, which owns the connection until the controller starts.

The timeout bounds the wait for the QUIC handshake, not the callback.
A callback that never returns blocks the process running it.

Boot-arg form: `-quic_dist auth_callback Mod:Fun`.

#### `register_with_epmd`

By default, `quic_dist` skips `epmd` registration entirely and uses
its own discovery. With `register_with_epmd = true`, the listener
calls `EpmdMod:register_node/3` (where `EpmdMod` is the kernel
`epmd_module` parameter, `erl_epmd` by default) so the node appears in the
configured registry. Useful in mixed-protocol clusters and for
tools that scrape `epmd` directly.

## Discovery Backends

### Static Discovery (`quic_discovery_static`)

Uses a statically configured list of nodes:

```erlang
{discovery_module, quic_discovery_static},
{nodes, [
    {'node1@host1', {"192.168.1.1", 4433}},
    {'node2@host2', {"192.168.1.2", 4433}}
]}
```

### DNS SRV Discovery (`quic_discovery_dns`)

Uses DNS SRV records for node discovery:

```erlang
{discovery_module, quic_discovery_dns},
{dns_domain, "cluster.example.com"}
```

Required DNS records:
```
_erlang-dist._quic.cluster.example.com. SRV 0 0 4433 node1.cluster.example.com.
_erlang-dist._quic.cluster.example.com. SRV 0 0 4433 node2.cluster.example.com.
```

### Custom Discovery

Implement the `quic_discovery` behaviour:

```erlang
-module(my_discovery).
-behaviour(quic_discovery).

-export([init/1, lookup/2, register/3, list_nodes/1]).

init(Opts) ->
    {ok, State}.

lookup(NodeName, Host) ->
    %% Return {ok, {IP, Port}} or {error, not_found}
    {ok, {{192,168,1,1}, 4433}}.

register(NodeName, Port, State) ->
    {ok, State}.

list_nodes(Host) ->
    {ok, [{'node1@host1', 4433}]}.
```

`list_nodes/1` can name a node with an atom or a `"name@host"` string.
Return strings for names read from outside the node, such as DNS
answers, since atoms are never freed.

## Session Resumption

Nodes do not resume sessions. Every connection between two nodes, a reconnect included, makes a full TLS handshake, and no distribution data is sent as 0-RTT. `quic_dist_tickets` can hold a ticket per node, but nothing in `quic_dist` uses it yet.

## Troubleshooting

### Connection Failures

1. **Certificate issues**: Ensure certificates are valid and accessible
2. **Port blocked**: Check firewall allows UDP traffic on the QUIC port
3. **Discovery failure**: Verify node addresses are correct in static config or DNS

### Tick Timeouts

If you see `net_tick_timeout` errors:

1. **Check network**: Ensure UDP packets can flow between nodes
2. **Enable keep-alive**: Set `keep_alive_interval` to `auto` or a specific interval
3. **Check congestion**: Heavy traffic may delay tick responses
4. **Verify liveness**: The fix in 0.11.0 uses QUIC packet counts for liveness

### Debugging

Enable distribution debug logging:

```erlang
logger:set_module_level(quic_dist, debug).
logger:set_module_level(quic_dist_controller, debug).
```

### Common Issues

**"no_credentials" error**:
- Ensure `cert_file` and `key_file` are set and files exist

**"discovery_failed" error**:
- Check `nodes` configuration or DNS records
- Verify network connectivity to target host

**Connection timeout**:
- Check UDP port is open (QUIC uses UDP)
- Verify target node is running and listening

## Security Considerations

1. **Use verify_peer in production**: With `verify_none` only the distribution cookie authenticates a node, and the cookie exchange is not bound to the QUIC connection, so anyone on the path can relay it. Each node's certificate must name the host in its node name (an IP address in its subjectAltName for `name@10.0.0.1`).
   Without `verify_peer`, or an `auth_callback` that names the node, a node accepts at most 100,000 unknown node names from peers that never show the cookie. OTP makes an atom of each before it checks the cookie, and atoms are never freed. Past that, a node it has never seen, or one that asks for a dynamic name, is refused until a restart, and the log says `dist_unknown_names_refused`.
2. **Certificate management**: Use short-lived certificates with auto-renewal
3. **Distribution cookie**: The Erlang distribution cookie is still used for application-level authentication
4. **ALPN**: Connections use `erlang-dist-2` (with `erlang-dist` fallback unless `handshake_framing` is `strict`) to prevent protocol confusion

## Performance Tuning

### Stream Count

Adjust the number of data streams (default 4):

```erlang
%% In quic_dist.hrl
-define(QUIC_DIST_DATA_STREAMS, 8).  % Increase for high throughput
```

### Flow Control

QUIC's flow control prevents overwhelming receivers. Adjust in `quic.hrl`:

```erlang
-define(DEFAULT_INITIAL_MAX_DATA, 786432).  % 768KB
-define(DEFAULT_INITIAL_MAX_STREAM_DATA, 524288).  % 512KB
```

### Keep-Alive

Enable keep-alive for long-lived connections:

```erlang
{quic, [
    {dist, [
        {keep_alive_interval, auto}  % Half of idle_timeout
    ]}
]}
```

## Docker Testing

Run the 2-node cluster test:

```bash
cd docker/dist
EXPECTED_NODES=2 docker compose --profile two build
EXPECTED_NODES=2 docker compose --profile two up
```

Run the 5-node cluster test:

```bash
cd docker/dist
EXPECTED_NODES=5 docker compose --profile five build
EXPECTED_NODES=5 docker compose --profile five up
```

## Comparison with ssl_dist

| Feature | ssl_dist | quic_dist |
|---------|----------|-----------|
| Transport | TCP + TLS | QUIC (UDP + TLS 1.3) |
| Head-of-line blocking | Yes | No (multiplexed streams) |
| Connection migration | No | Yes |
| EPMD dependency | Yes (can replace) | No (built-in discovery) |
| Liveness detection | TCP keepalive + ticks | QUIC packets + PING |

## References

- [RFC 9000 - QUIC: A UDP-Based Multiplexed and Secure Transport](https://www.rfc-editor.org/rfc/rfc9000)
- [RFC 9001 - Using TLS to Secure QUIC](https://www.rfc-editor.org/rfc/rfc9001)
- [RFC 9002 - QUIC Loss Detection and Congestion Control](https://www.rfc-editor.org/rfc/rfc9002)
- [Erlang Distribution Protocol](https://www.erlang.org/doc/apps/erts/erl_dist_protocol.html)
