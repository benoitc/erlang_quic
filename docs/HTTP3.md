# HTTP/3 Documentation

This document covers the HTTP/3 implementation (RFC 9114) built on top of the QUIC transport layer.

## Overview

The HTTP/3 layer provides a high-level API for HTTP semantics over QUIC, including:

- Client connections and requests
- Server request handling
- Server push (RFC 9114 Section 4.6)
- QPACK header compression (RFC 9204)
- Graceful shutdown via GOAWAY

## Public API Reference

All functions are exported from the `quic_h3` module.

### Client API

#### connect/2, connect/3

Establish an HTTP/3 connection to a server.

```erlang
-spec connect(Host, Port) -> {ok, conn()} | {error, term()}.
-spec connect(Host, Port, Opts) -> {ok, conn()} | {error, term()}.
```

**Arguments:**
- `Host` - Hostname, IP address, or binary
- `Port` - TCP port number
- `Opts` - Connection options map

**Options:**

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `sync` | boolean | `false` | Wait for H3 connection before returning |
| `connect_timeout` | integer | 5000 | Timeout in ms for sync connect |
| `cert` | binary | - | Client certificate (DER) |
| `key` | term | - | Client private key |
| `cacerts` | [binary()] | - | CA certificates for verification |
| `cacertfile` | file path | - | PEM file holding those CA certificates, read once at connect |
| `verify` | atom | - | `verify_none` or `verify_peer` |
| `settings` | map | - | HTTP/3 settings |
| `quic_opts` | map | - | Additional QUIC options |
| `notify_streams_available` | boolean | `false` | After a request refused with `{error, stream_limit}`, send `{streams_available, bidi}` once one would open again |
| `notify_peer_address` | boolean | `false` | Send `{peer_address_changed, OldAddr, NewAddr}` each time the peer's address changes. See [Following the client's address](SERVER_GUIDE.md#following-the-clients-address) |
| `qpack_never_indexed` | boolean | `false` | Deliver a field the server sent as a never-indexed literal as `{Name, Value, never_indexed}`; see [Never-indexed fields](#never-indexed-fields) |
| `max_buffered_body` | integer | 16 MiB | Bytes held across the connection's streams: partial frames past the first `max_field_section_size` bytes, and push streams that arrive before their PUSH_PROMISE. A stream whose partial frame would pass it is reset with `H3_EXCESSIVE_LOAD`; push streams waiting for their promise past it close the connection with that code |

**Example:**

```erlang
{ok, Conn} = quic_h3:connect("example.com", 443, #{sync => true}).
```

When the server closes the connection while it is being set up, you get
`{error, Reason}` with the reason the connection closed with, whenever
the close arrives. A server that refuses you after the handshake gives
`{peer_closed, transport, Code, FrameType, Phrase}`; one that requires a
client certificate and gets none uses code `16#174`:

```erlang
case quic_h3:connect(Host, Port, #{sync => true}) of
    {ok, Conn} -> {ok, Conn};
    {error, {peer_closed, transport, 16#174, _, _}} -> {error, client_cert_required};
    {error, Reason} -> {error, Reason}
end.
```

Without `sync`, a close that arrives once `connect/3` has returned
reaches you as `{quic_h3, Conn, {closed, Reason}}`.

#### request/2, request/3

Send an HTTP request.

```erlang
-spec request(conn(), headers()) -> {ok, stream_id()} | {error, term()}.
-spec request(conn(), headers(), map()) -> {ok, stream_id()} | {error, term()}.
```

Opens a new request stream and sends the HEADERS frame. Returns the stream ID for tracking the response.

**Required pseudo-headers:**

| Header | Description |
|--------|-------------|
| `:method` | HTTP method (GET, POST, etc.) |
| `:scheme` | URL scheme (https) |
| `:path` | Request path |
| `:authority` | Host authority |

**Example:**

```erlang
Headers = [
    {<<":method">>, <<"GET">>},
    {<<":scheme">>, <<"https">>},
    {<<":path">>, <<"/">>},
    {<<":authority">>, <<"example.com">>}
],
{ok, StreamId} = quic_h3:request(Conn, Headers).
```

**Options:**

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `end_stream` | boolean | `true` | Close the request side after the headers |
| `flow_control` | `auto \| manual` | `auto` | `manual` holds the response body until you call `consume/3`; see [Receive backpressure](#receive-backpressure) |
| `early_data` | boolean | `false` | `true` sends the request as 0-RTT whatever its method; see below |

On a resumed connection a request made before the handshake completes
goes out as 0-RTT data, which an attacker can replay. GET, HEAD, OPTIONS
and TRACE are sent that way. Any other method waits: `request/3` returns
once the handshake has completed and the request is sent then (RFC 8470
Section 4). Pass `early_data => true` only for a request the server can
safely receive twice.

#### wait_connected/2

Block until the connection is established.

```erlang
-spec wait_connected(conn(), timeout()) -> ok | {error, timeout}.
```

Blocks until the connection is established and SETTINGS exchanged, or until the timeout expires.

### Never-indexed fields

Use this when a field value must stay out of QPACK's compression tables,
such as a credential, or when you forward fields from one connection to
another and must keep that property on the next hop (RFC 9204 Section
7.1.3).

To send a field that way, give it a third element. It works on any
connection, in requests, responses, trailers and pushes:

```erlang
Headers = [
    {<<":method">>, <<"GET">>},
    {<<":scheme">>, <<"https">>},
    {<<":path">>, <<"/">>},
    {<<":authority">>, <<"example.com">>},
    {<<"authorization">>, Token, never_indexed}
],
{ok, StreamId} = quic_h3:request(Conn, Headers).
```

To see which fields the peer sent that way, open the connection with
`qpack_never_indexed => true`:

```erlang
{ok, Conn} = quic_h3:connect(Host, Port, #{qpack_never_indexed => true}),
receive
    {quic_h3, Conn, {response, StreamId, Status, RespHeaders}} ->
        %% a marked field arrives as {Name, Value, never_indexed}
        Forward = RespHeaders
end.
```

Notes:

- Without the option every field arrives as `{Name, Value}`, as before.
- With it, a marked field is a three-element tuple in the `request`,
  `response`, `trailers`, `push_promise`, `push_stream`, `push_response`
  and `push_trailers` events and in the request handler's headers, so
  match on both shapes. `lists:keyfind/3` finds either.
- The server options `start_server/3` and `accept/2` take
  `qpack_never_indexed` too.

### Shared API (Client and Server)

#### send_data/3, send_data/4

Send body data on a request stream.

```erlang
-spec send_data(conn(), stream_id(), binary()) -> ok | {error, term()}.
-spec send_data(conn(), stream_id(), binary(), boolean()) -> ok | {error, term()}.
```

For clients, this sends request body data. For servers, this sends response body data.
Set `Fin` to `true` to indicate the end of the body.

On the server, after a HEAD, 204 or 304 response it returns `ok` and sends
nothing. Before a final response, with nothing or only a 1xx sent, it returns
`{error, no_final_response}`. See [Responses without content](#responses-without-content).

#### send_trailers/3

Send trailers on a request stream.

```erlang
-spec send_trailers(conn(), stream_id(), headers()) -> ok | {error, term()}.
```

Trailers are sent after the body and signal the end of the stream. On the
server they follow the same rules as `send_data/4`: `ok` with nothing sent after
a HEAD, 204 or 304 response, `{error, no_final_response}` before a final one.

#### cancel/2, cancel/3

Cancel a stream.

```erlang
-spec cancel(conn(), stream_id()) -> ok.
-spec cancel(conn(), stream_id(), error_code()) -> ok.
```

Cancels the stream with `H3_REQUEST_CANCELLED` (default) or a specific error code.

#### goaway/1

Initiate graceful shutdown.

```erlang
-spec goaway(conn()) -> ok.
```

Sends a GOAWAY frame to the peer. No new requests will be accepted, but existing streams will complete.

After a GOAWAY, sent or received, `request/2,3` returns `{error, goaway_sent}` or `{error, goaway_received}`. Everything else keeps working on the streams already open: `send_data/4`, `send_trailers/3`, `send_response/4`, `cancel/2,3`, `set_stream_handler/3,4`, the query functions, and the `stream_reset` and `stop_sending` events the peer sends.

#### close/1

Close the connection.

```erlang
-spec close(conn()) -> ok.
```

Immediately closes the HTTP/3 connection and underlying QUIC connection.

#### close/2

Close the connection with an HTTP/3 error code.

```erlang
-spec close(conn(), error_code()) -> ok.
```

Same as `close/1`, but the peer receives `ErrorCode` in CONNECTION_CLOSE.
Use it for connection errors the application detects, such as
`H3_SETTINGS_ERROR` (0x109) or `H3_ID_ERROR` (0x108) in WebTransport.

```erlang
ok = quic_h3:close(Conn, 16#109).
```

#### set_stream_handler/3, set_stream_handler/4

Register a handler to receive stream body data.

```erlang
-spec set_stream_handler(conn(), stream_id(), pid()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
-spec set_stream_handler(conn(), stream_id(), pid(), map()) ->
    ok | {ok, [{binary(), boolean()}]} | {error, term()}.
```

By default, body data messages are sent to the connection owner. For server handlers that need to receive body data (e.g., POST bodies), call this function to redirect data to the handler process.

The handler will receive messages of the form:
`{quic_h3, Conn, {data, StreamId, Data, Fin}}`

If data arrived before registration, it is returned as a list of `{Data, Fin}` tuples.

**Options:**

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `drain_buffer` | boolean | `true` | Return buffered data instead of sending as messages |
| `flow_control` | `auto \| manual` | unchanged | `manual` grants the peer credit only for what you return with `consume/3`; see [Receive backpressure](#receive-backpressure) |

**Example:**

```erlang
handle_request(Conn, StreamId, <<"POST">>, _Path, _Headers) ->
    case quic_h3:set_stream_handler(Conn, StreamId, self()) of
        ok ->
            receive_body(Conn, StreamId, <<>>);
        {ok, BufferedChunks} ->
            Body = process_chunks(BufferedChunks),
            receive_body(Conn, StreamId, Body)
    end.
```

Register promptly. Until you do, the peer can send at most one stream
window on that request (`max_stream_data_bidi_remote`), and the
connection holds what it sent for you. If you send the complete response
without registering and your process then ends, the client is asked to
stop sending the rest of the body (STOP_SENDING with `H3_NO_ERROR`) and
what was held is dropped. To read a body after answering, register
before your process ends. What it holds counts against
`max_buffered_body`: the total one connection will hold across all of
its streams, 16 MiB by default. A
stream whose body would cross the budget is reset with `H3_EXCESSIVE_LOAD`
and the connection carries on; you are told with
`{stream_reset, StreamId, ?H3_EXCESSIVE_LOAD}`, so nothing is left waiting
on it. Once you have registered, pieces are
forwarded as they arrive and nothing is held, so a body of any size
streams through.

```erlang
quic_h3:start_server(my_server, 4433, #{
    cert => Cert,
    key => Key,
    handler => fun handle_request/5,
    max_buffered_body => 4 * 1024 * 1024
}).
```

#### unset_stream_handler/2

Unregister a stream handler.

```erlang
-spec unset_stream_handler(conn(), stream_id()) -> ok.
```

Future data will be sent to the connection owner. A `manual` stream goes
back to `auto`, since nothing is left to consume its data, unless the
server was started with `handler => none`: the owner then consumes
it. What the handler was given counts as consumed; what the owner was given
before is still owed.

#### consume/3

Return receive credit on a `flow_control => manual` stream.

```erlang
-spec consume(conn(), stream_id(), non_neg_integer()) -> ok | {error, term()}.
```

Returns `ok`, and does nothing, on an `auto` stream. Returns
`{error, unknown_stream}` once the stream is finished or reset.

#### Receive backpressure

By default a stream grants the peer credit as data arrives, so a handler
that stops reading lets its mailbox grow without bound. Use
`flow_control => manual` when you forward the body somewhere that can
push back, such as a TCP socket, and call `consume/3` after processing
each piece:

```erlang
ok = quic_h3:set_stream_handler(Conn, StreamId, self(), #{flow_control => manual}),
receive
    {quic_h3, Conn, {data, StreamId, Data, _Fin}} ->
        ok = gen_tcp:send(Socket, Data),
        ok = quic_h3:consume(Conn, StreamId, byte_size(Data))
end.
```

On a client, pass the option to `request/3` instead. Notes:

- Count payload bytes only. The HTTP/3 framing around them is credited
  for you.
- The peer can send at most one stream window past what you consumed:
  `max_stream_data_bidi_remote` for a request the peer opened,
  `max_stream_data_bidi_local` for one you opened, capped at
  `max_receive_window`. A request the peer opens gets no credit before
  you register, so this holds from its first byte. Unconsumed bytes earn
  no connection credit either.
- Data buffered before you registered is handed to you like any other
  and has to be consumed too.
- If the handler exits or calls `unset_stream_handler/2`, the stream goes
  back to `auto`. On a server started with `handler => none` it
  goes back to the owner instead, still `manual`.

#### get_settings/1

Get local HTTP/3 settings.

```erlang
-spec get_settings(conn()) -> map().
```

#### get_peer_settings/1

Get peer HTTP/3 settings.

```erlang
-spec get_peer_settings(conn()) -> map() | undefined.
```

Returns `undefined` if SETTINGS has not been received yet.

### Server API

#### start_server/3

Start an HTTP/3 server.

```erlang
-spec start_server(Name, Port, Opts) -> {ok, pid()} | {error, term()}.
```

**Arguments:**
- `Name` - Server name (atom)
- `Port` - Listen port
- `Opts` - Server options map

**Options:**

| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `cert` | binary | Yes | DER-encoded certificate |
| `key` | term | Yes | Private key |
| `verify` | atom or boolean | No | `verify_peer` or `true` asks the client for a certificate and validates one it sends; a client without one is still accepted. Needs `cacerts` or `cacertfile`, or the start fails with `client_auth_needs_cacerts`. Default `false` |
| `require_client_cert` | boolean | No | Ask for a client certificate and refuse a client that sends none. Needs `cacerts` or `cacertfile` too. Default `false` |
| `cacerts` | [binary()] | No | CA certificates (DER) to check client certificates against |
| `cacertfile` | file path | No | PEM file holding those CA certificates, read once at start |
| `handler` | fun/5, module or `none` | No | Request handler. `none` starts no process per request: the connection's owner is sent the requests and their bodies, and returns credit with `consume/3`; see [Serve a connection from one process](#serve-a-connection-from-one-process) |
| `request_end_stream` | boolean | No | Send the owner `{request, StreamId, Method, Path, Headers, EndStream}`; `EndStream` is `true` for a request without a body. Default `false` |
| `notify_peer_address` | boolean | No | Send the owner `{peer_address_changed, OldAddr, NewAddr}` each time the client's address changes, before the requests that come from there. See [Following the client's address](SERVER_GUIDE.md#following-the-clients-address). Default `false` |
| `settings` | map | No | HTTP/3 settings |
| `quic_opts` | map | No | Additional QUIC options; an option given here wins over the same one above |
| `defer_requests_until_settings` | boolean | No | Hold each request, and each stream a `stream_type_handler` would see, until the client's SETTINGS arrive, so `get_peer_settings/1` is a map in the handler. What is held counts against `max_buffered_body`. WebTransport draft-17 requires it. Default `false` |

The handler can be:
- A function: `fun(Conn, StreamId, Method, Path, Headers) -> ok`
- A module implementing `handle_request/5`
- `none`: the connection's owner answers

**Example:**

```erlang
{ok, _} = quic_h3:start_server(my_server, 4433, #{
    cert => CertDer,
    key => KeyTerm,
    handler => fun(Conn, StreamId, <<"GET">>, Path, _) ->
        Body = <<"Hello from ", Path/binary>>,
        quic_h3:send_response(Conn, StreamId, 200, []),
        quic_h3:send_data(Conn, StreamId, Body, true)
    end
}).
```

#### accept/2

Start HTTP/3 on a QUIC connection you already hold, and get the HTTP/3
process back. You need it when one listener serves HTTP/3 and other
protocols on the same port, told apart by ALPN: `quic:start_server/3`
picks each connection's owner with an `alpn_handler`, and the hook calls
`accept/2` for the connections that negotiated `h3`.

```erlang
-spec accept(QuicConn, Opts) -> {ok, pid()} | {error, term()} when
    QuicConn :: pid(),
    Opts :: quic_h3:accept_opts().
```

**Arguments:**
- `QuicConn` - The QUIC connection, the first argument of `alpn_handler`
- `Opts` - HTTP/3 options for this connection

**Options:**

| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `handler` | fun/5, module or `none` | No | Request handler, as for `start_server/3` |
| `request_end_stream` | boolean | No | Say in the `request` event whether the request has a body, as for `start_server/3`. Default `false` |
| `owner` | pid | No | Receives the owner events (datagrams, claimed streams). Default: the caller, which inside `alpn_handler` is the QUIC connection process, so pass it |
| `settings` | map | No | HTTP/3 settings |
| `stream_type_handler` | fun/3 | No | Claims peer streams by their first varint |
| `h3_datagram_enabled` | boolean | No | Enable HTTP datagrams (RFC 9297). Default `false` |
| `max_buffered_body` | integer | No | Bytes held for the application across the connection's streams. Default 16 MiB |
| `max_owner_queue` | integer or `infinity` | No | Drop HTTP/3 datagrams and session tickets, and hold `peer_address_changed`, while the owner has more messages waiting. Default 1000. New streams wait too, by the listener's own `max_owner_queue`. An owner shared by several connections holds back all of them: give each its own, or let a request handler answer |
| `defer_requests_until_settings` | boolean | No | Hold requests until the client's SETTINGS arrive. Default `false` |
| `stream_reset_final_size` | boolean | No | Report a claimed stream's reset with its final size. Default `false` |
| `notify_streams_available` | boolean | No | Send `{streams_available, Dir}` after an open refused with `stream_limit`. Default `false` |
| `qpack_never_indexed` | boolean | No | Deliver never-indexed fields as `{Name, Value, never_indexed}`. Default `false` |

**Steps:**

1. Start the listener with every ALPN you serve and an `alpn_handler`.
2. In the hook, call `accept/2` for `h3` and return its result. The
   HTTP/3 process becomes the connection's owner during the handshake,
   before any stream event.
3. Set on the listener the QUIC options `start_server/3` would have set
   for you:
   - `stream_reset_final_size => true`, so claimed stream resets carry
     their final size;
   - `notify_streams_available => true`, when you pass it to `accept/2`;
   - `notify_peer_address => true`, when the owner should get `peer_address_changed`;
   - `max_datagram_frame_size` (for example `65535`), when you pass
     `h3_datagram_enabled => true`.

**Example:**

```erlang
Router = spawn(fun my_router:loop/0),
{ok, _} = quic:start_server(my_server, 4433, #{
    cert => CertDer,
    key => KeyTerm,
    alpn => [<<"h3">>, <<"myproto">>],
    stream_reset_final_size => true,
    alpn_handler => fun
        (Conn, <<"h3">>) ->
            quic_h3:accept(Conn, #{handler => fun my_http:handle/5, owner => Router});
        (Conn, <<"myproto">>) ->
            {ok, spawn(fun() -> myproto:loop(Conn) end)}
    end
}).
```

Bad options return `{error, {bad_opts, _}}`, and the returned error fails
the handshake with `handshake_failure`.

#### stop_server/1

Stop an HTTP/3 server.

```erlang
-spec stop_server(atom()) -> ok | {error, term()}.
```

#### send_response/4

Send an HTTP response (server only).

```erlang
-spec send_response(conn(), stream_id(), status(), headers()) -> ok | {error, term()}.
```

Sends the response status and headers. The body should be sent separately using `send_data/4`.

Status 101 returns `{error, status_101_forbidden}`. A 1xx is interim and may be
followed by more; Content-Length is removed from it.

#### respond/5

Send a full response, status, headers and body, in one call (server only).

```erlang
-spec respond(conn(), stream_id(), status(), headers(), binary()) -> ok | {error, term()}.
```

The HEADERS and the body go out together and end the stream. A HEAD, 204 or 304
response sends no body. A 1xx returns `{error, informational_status}`; send it
with `send_response/4`.

#### Responses without content

A final response to HEAD, and any 204 or 304, has no content (RFC 9110 Section
6.4.1). This applies when you answer HEAD, or answer with 204 No Content or
304 Not Modified.

```erlang
handle(Conn, StreamId, <<"HEAD">>, _Path, _Headers) ->
    ok = quic_h3:send_response(Conn, StreamId, 200, [{<<"content-length">>, <<"1024">>}]);
handle(Conn, StreamId, _Method, _Path, _Headers) ->
    ok = quic_h3:send_response(Conn, StreamId, 204, []),
    %% dropped: returns ok and sends nothing
    ok = quic_h3:send_data(Conn, StreamId, <<"ignored">>, true).
```

- `send_response/4` sends the HEADERS at once and ends the stream; `respond/5` sends no body.
- `send_data/4` and `send_trailers/3` after it return `ok` and send nothing.
- Content-Length is removed from a 204 (RFC 9110 Section 8.6). A 304 and a HEAD response keep it.
- Before a final response, `send_data/4` and `send_trailers/3` return `{error, no_final_response}` (RFC 9114 Section 4.1).
- Status 101 is refused with `{error, status_101_forbidden}` (RFC 9114 Section 4.5).
- Pushed responses follow the same rules with `send_push_response/4` and `send_push_data/4`.
- As a client, DATA with content on such a response resets the stream with H3_MESSAGE_ERROR and none of it is delivered. A 101 received is reset the same way.

### Server Push API (RFC 9114 Section 4.6)

#### push/3

Initiate a server push (server only).

```erlang
-spec push(conn(), stream_id(), headers()) -> {ok, push_id()} | {error, term()}.
```

Sends a PUSH_PROMISE on the request stream and allocates a push ID.
Returns the push ID for subsequent `send_push_response`/`send_push_data` calls.

The Headers should contain the pseudo-headers for the pushed request:
`:method`, `:scheme`, `:authority`, and `:path`.

**Example:**

```erlang
{ok, PushId} = quic_h3:push(Conn, StreamId, [
    {<<":method">>, <<"GET">>},
    {<<":scheme">>, <<"https">>},
    {<<":authority">>, <<"example.com">>},
    {<<":path">>, <<"/style.css">>}
]).
```

#### send_push_response/4

Send response headers on a push stream (server only).

```erlang
-spec send_push_response(conn(), push_id(), status(), headers()) -> ok | {error, term()}.
```

After `push/3` returns a push ID, use this to send the response headers. A
pushed response to HEAD, or a 204 or 304, ends the push stream. Status 101
returns `{error, status_101_forbidden}`.

#### send_push_data/4

Send data on a push stream (server only).

```erlang
-spec send_push_data(conn(), push_id(), binary(), boolean()) -> ok | {error, term()}.
```

Set `Fin` to `true` to indicate this is the last data. After a HEAD, 204 or 304
pushed response it returns `ok` and sends nothing; before a final response it
returns `{error, no_final_response}`.

### Client Push API

#### set_max_push_id/2

Set the maximum push ID (client only).

```erlang
-spec set_max_push_id(conn(), push_id()) -> ok | {error, term()}.
```

This enables server push up to the specified push ID. Call this after connecting to allow the server to push resources. The MaxPushId cannot be decreased once set.

**Example:**

```erlang
%% Enable push with up to 10 promised resources (push IDs 0-9)
ok = quic_h3:set_max_push_id(Conn, 9).
```

#### cancel_push/2

Cancel a push (client only).

```erlang
-spec cancel_push(conn(), push_id()) -> ok.
```

Sends CANCEL_PUSH to tell the server we don't want this push. Can be called after receiving a `push_promise` notification.

### Extension Streams (stream_type_handler)

HTTP/3 layers extensions on top of unidirectional streams by assigning
them new type codepoints — WebTransport's `WT_STREAM` (varint `0x54`) is
the canonical example. By default, RFC 9114 §6.2.3 says the server MUST
ignore unknown types: the bytes are discarded and the stream is left
alone. Set `stream_type_handler` to take them over instead.

The handler is a function the connection calls whenever it sees a new
uni stream with a type it doesn't recognise:

```erlang
stream_type_handler => fun((uni, StreamId, VarintType) -> claim | ignore)
```

Return `claim` to take ownership of the stream, or `ignore` to fall back
to the default discard. The option can be passed to either
`quic_h3:connect/3` or `quic_h3:start_server/3`.

```erlang
Claim = fun
    (uni, _StreamId, 16#54) -> claim;   %% WebTransport WT_STREAM
    (_, _, _)               -> ignore
end,
{ok, _} = quic_h3:start_server(my_server, 4433, #{
    cert => Cert, key => Key,
    handler => fun my_http_handler/5,
    stream_type_handler => Claim
}).
```

Once a stream is claimed, the connection owner receives these events:

| Event | Description |
|-------|-------------|
| `{stream_type_open, uni, StreamId, VarintType}` | Claim accepted; no payload yet |
| `{stream_type_data, uni, StreamId, Data, Fin}` | Raw bytes received on the claimed stream |
| `{stream_type_closed, uni, StreamId}` | Peer closed the stream |

To send on a claimed stream, retrieve the QUIC connection with
`quic_h3:get_quic_conn/1` and call `quic:send_data/4` directly; H3 does
not frame or encode the payload.

Bidirectional streams go through the same claim hook. The handler is
consulted on the first varint of every peer-initiated bidi stream,
before HTTP/3 request parsing kicks in. WebTransport's
`WT_BIDI_SIGNAL` (varint `0x41`) is the canonical use:

```erlang
Claim = fun
    (uni,  _StreamId, 16#54) -> claim;   %% WT_STREAM
    (bidi, _StreamId, 16#41) -> claim;   %% WT_BIDI_SIGNAL
    (_, _, _)                -> ignore
end,
```

On claim, the owner sees bidi versions of the same events:

| Event | Description |
|-------|-------------|
| `{stream_type_open, bidi, StreamId, VarintType}` | Claim accepted; no payload yet |
| `{stream_type_data, bidi, StreamId, Data, Fin}` | Raw bytes on the claimed stream |
| `{stream_type_closed, bidi, StreamId}` | Peer closed the stream |
| `{stream_type_reset, bidi, StreamId, ErrorCode}` | Peer reset the stream with a non-zero code |
| `{stream_type_stop_sending, bidi, StreamId, ErrorCode}` | Peer sent STOP_SENDING |

A WebTransport session counts the bytes of a reset stream against its
WT_MAX_DATA limit up to the stream's final size, including bytes that
never arrived (draft-ietf-webtrans-http3-17 Section 5.4). Set
`stream_reset_final_size => true` on `quic_h3:connect/3` or
`quic_h3:start_server/3` (or in a `connection_handler` result) and a
peer reset of a claimed stream, uni or bidi, is reported as:

| Event | Description |
|-------|-------------|
| `{stream_type_reset, Dir, StreamId, ErrorCode, FinalSize}` | Peer reset the stream; `FinalSize` is the RESET_STREAM (or RESET_STREAM_AT) final size |

Without the option the events above are unchanged.

On `ignore`, the bidi stream falls back to the HTTP/3 request path
exactly as if the hook had never fired — every buffered byte
(including the varint that was peeked) is replayed through the
request parser, so legitimate `HEADERS`-starting peers are
unaffected.

The same claimed-stream reset/stop_sending events fire on uni
streams too.

#### Receive credit on a claimed stream

A claimed stream earns receive credit as its bytes reach the owner's
mailbox, so a peer can send as fast as the connection carries it, however
far behind the owner is. To hold the peer to one stream window past what
you have handled, claim the stream with manual credit and return credit
with `quic_h3:consume/3` as you handle each `stream_type_data` event:

```erlang
Claim = fun
    (uni,  _StreamId, 16#54) -> {claim, #{flow_control => manual}};
    (bidi, _StreamId, 16#41) -> {claim, #{flow_control => manual}};
    (_, _, _)                -> ignore
end,

%% in the owner:
{quic_h3, Conn, {stream_type_data, _Dir, StreamId, Data, _Fin}} ->
    handle(Data),
    ok = quic_h3:consume(Conn, StreamId, byte_size(Data))
```

Count the payload only: the stream type is credited for you. `claim` and
`{claim, #{flow_control => auto}}` keep credit following delivery, and
`consume/3` is then a no-op. Any other result ignores the stream.

### Client-initiated claimed bidi streams

The peer-initiated path above covers streams the remote opens. A
client that needs to *open* a bidi stream with its own extension
signal (e.g. WebTransport's `WT_BIDI_SIGNAL` `0x41`) uses
`quic_h3:open_bidi_stream/1,2`:

```erlang
{ok, StreamId} = quic_h3:open_bidi_stream(H3Conn, 16#41),
QuicConn = quic_h3:get_quic_conn(H3Conn),
ok = quic:send_data(QuicConn, StreamId,
                    <<SignalVarint/binary, SessionVarint/binary, Payload/binary>>,
                    false).
```

The H3 connection records the claim in the same table peer-initiated
claims use, emits `{stream_type_open, bidi, StreamId, SignalType}`
to the owner at open time, and routes inbound bytes on the stream
as `{stream_type_data, bidi, ...}` events instead of HTTP/3 request
frames.

Open it with `quic_h3:open_bidi_stream/3` and
`#{flow_control => manual}` to give it manual receive credit before the
peer can send on it. Everything the peer sends on it is payload, so
consume the full `Data` of each `stream_type_data` event:

```erlang
{ok, StreamId} = quic_h3:open_bidi_stream(H3Conn, 16#41, #{flow_control => manual}).
```

`open_bidi_stream/1` and `open_bidi_stream(Conn, undefined)` skip
the claim and return a plain bidi stream that the H3 layer will
treat as a normal request.

The caller is responsible for writing the signal-type varint and
any session/header prefix; this API is extension-agnostic.

### Locally opened claimed uni streams

`quic_h3:open_uni_stream/2` opens a unidirectional stream of an extension
type (e.g. WebTransport's `0x54`), writes the stream-type varint and
claims it. The owner gets `{stream_type_open, uni, StreamId, StreamType}`
at open time, and `{stream_type_stop_sending, uni, StreamId, ErrorCode}`
if the peer stops the stream. Write the rest, such as the session id,
with `quic:send_data/4`:

```erlang
{ok, StreamId} = quic_h3:open_uni_stream(H3Conn, 16#54),
ok = quic:send_data(quic_h3:get_quic_conn(H3Conn), StreamId,
                    <<SessionVarint/binary, Payload/binary>>, false).
```

A uni stream opened with `quic:open_unidirectional_stream/1` instead is
unknown to quic_h3, and the peer's STOP_SENDING on it is not reported.

### Per-connection owner

By default every H3 connection spawned by `start_server/3` delivers
extension-stream events (claimed streams, H3 datagrams) to the single
process that called `start_server/3`. Extension libraries that host
many concurrent sessions on one listener can pick a dedicated owner
pid per H3 connection via the `connection_handler` option:

```erlang
{ok, _} = quic_h3:start_server(my_server, 4433, #{
    cert => Cert, key => Key,
    stream_type_handler => Claim,
    h3_datagram_enabled => true,
    connection_handler => fun(_QuicConnPid) ->
        #{owner => spawn(fun my_router:loop/0)}
    end
}).
```

The returned map's `owner`, `handler`, `stream_type_handler`,
`h3_datagram_enabled`, `max_buffered_body`,
`defer_requests_until_settings`, `request_end_stream`
and `settings` keys replace
the listener defaults for that single connection; absent keys inherit. A
`max_buffered_body` that is not a byte count fails the listener at start,
or that one connection when it comes from this hook.

### Serve a connection from one process

By default each request runs in a process of its own, which registers for
the body with `set_stream_handler/3,4`. When you already run one process
per connection, as a web framework or a proxy does, let that process
receive everything: requests, bodies, trailers and resets come to it in
arrival order, with no extra process and no call per request.

Return the owner from `connection_handler`, with `handler => none`:

```erlang
{ok, _} = quic_h3:start_server(my_server, 4433, #{
    cert => Cert, key => Key,
    connection_handler => fun(_QuicConn) ->
        #{
            owner => spawn(fun() -> loop(#{}) end),
            handler => none,
            request_end_stream => true
        }
    end
}).
```

Then handle the events of all the connection's requests in one loop, and
return credit with `consume/3` once you have processed a piece:

```erlang
loop(Bodies) ->
    receive
        {quic_h3, Conn, {request, Id, _Method, _Path, _Headers, true}} ->
            _ = quic_h3:respond(Conn, Id, 200, [], <<"no body">>),
            loop(Bodies);
        {quic_h3, _Conn, {request, Id, _Method, _Path, _Headers, false}} ->
            loop(Bodies#{Id => 0});
        {quic_h3, Conn, {data, Id, Data, Fin}} ->
            #{Id := Size0} = Bodies,
            Size = Size0 + byte_size(Data),
            _ = quic_h3:consume(Conn, Id, byte_size(Data)),
            case Fin of
                true ->
                    _ = quic_h3:respond(Conn, Id, 200, [], integer_to_binary(Size)),
                    loop(maps:remove(Id, Bodies));
                false ->
                    loop(Bodies#{Id := Size})
            end;
        {quic_h3, _Conn, {stream_reset, Id, _Code}} ->
            loop(maps:remove(Id, Bodies));
        {quic_h3, _Conn, {closed, _Reason}} ->
            ok;
        {quic_h3, _Conn, _Other} ->
            loop(Bodies)
    end.
```

Notes:

- A client can send at most one stream window per request past what you
  consumed, and unconsumed bytes earn no connection credit, so a slow
  owner slows the client down instead of filling its mailbox.
- `EndStream` is `true` when the request ended with its HEADERS; no
  `data` event follows. Otherwise the body ends with a `data` event whose
  `Fin` is `true`, possibly empty. Trailers come before that last event.
- Without `request_end_stream`, the event is
  `{request, StreamId, Method, Path, Headers}` and every request ends
  with a `data` event.
- To hand one stream to another process, for a WebSocket for example,
  call `set_stream_handler/4` with `#{flow_control => auto}` or `manual`.
  Pieces you were already sent stay in your mailbox: forward them, and
  consume them yourself, since they stay owed whoever has the stream.
- If that process ends or calls `unset_stream_handler/2`, the stream comes
  back to you, `manual`. What it was given and had not consumed counts as
  consumed, so it must not consume that any more.
- `consume/3` counts against what the caller was given first, then against
  the rest.
- If you answer before the body has ended, you still receive the rest.
  Keep consuming it, or ask the client to stop with
  `quic:stop_sending(quic_h3:get_quic_conn(Conn), StreamId, 16#100)`
  (`H3_NO_ERROR`).
- Set `owner`. Without it the events go to the listener process, which
  drops them, and nothing answers.

#### `connection_handler` vs `set_stream_handler/3`

These solve different problems and compose rather than overlap.

- `set_stream_handler/3,4` reroutes the body `{data, StreamId, Data,
  Fin}` events of an *already-classified HTTP/3 request stream* to a
  chosen pid, returning any bytes buffered before registration. It
  only works on streams already present in the connection's request
  map; extension-claimed streams (WT uni `0x54`, WT bidi `0x41`)
  aren't request streams and can't be registered this way. The
  peer abandoning the stream (`{stream_reset, ...}`,
  `{stop_sending, ...}`) also goes to that pid. Other events on the
  same request stream (`{request, ...}`, `{trailers, ...}`) still
  reach the connection owner.
- `connection_handler` picks the *connection's* owner pid at
  construction, before any stream exists. Every connection-level
  event — `{connected, ...}`, `{request, ...}`,
  `{stream_type_*, ...}`, `{datagram, StreamId, ...}` — is routed to
  it. Use this to spawn one router process per H3 connection when
  hosting many concurrent extension sessions on a single listener.

A WebTransport or CONNECT-UDP server uses `connection_handler` to
create a per-connection router and then simply consumes
`{stream_type_*, ...}` or `{datagram, ...}` events directly.
`set_stream_handler` isn't involved unless the same connection is
also serving plain HTTP/3 requests whose bodies benefit from
streaming to a different process.

### HTTP Datagrams (RFC 9297)

Enable with `h3_datagram_enabled => true` on either
`quic_h3:connect/3` or `quic_h3:start_server/3`. The H3 layer then
advertises `SETTINGS_H3_DATAGRAM = 1`, and — unless you explicitly set
`max_datagram_frame_size` in your QUIC options — automatically opens
RFC 9221 datagram support with a 65535-byte cap. Both sides must
negotiate for the extension to go live; check with
`quic_h3:h3_datagrams_enabled/1`.

Each datagram is bound to a request stream via a quarter-stream-id
varint prefix; that encoding is applied automatically. Callers just
supply the stream id and payload:

```erlang
{ok, _} = quic_h3:start_server(my_server, 4433, #{
    cert => Cert, key => Key,
    handler => fun my_http_handler/5,
    h3_datagram_enabled => true
}).

%% Inside a handler, once you have a StreamId for the request:
ok = quic_h3:send_datagram(Conn, StreamId, <<"ping">>).
```

The owner process receives one event per inbound datagram:

| Event | Description |
|-------|-------------|
| `{datagram, StreamId, Payload}` | H3 datagram delivered on the given request stream |

Datagrams for unknown stream ids are dropped silently per RFC 9297 §5.
`quic_h3:max_datagram_size/2` reports the largest payload that can be
sent now: `quic:datagram_max_size/1` minus the quarter-stream-id
prefix. Everything
else — loss, congestion drops, PMTU clamping — surfaces as the
RFC 9221 error atoms from the QUIC layer (`datagram_too_large`,
`datagram_too_large_for_path`, `congestion_limited`, etc.).

This is the layer a CONNECT-UDP (RFC 9298) library builds on: once
HTTP Datagrams are live on an extended CONNECT stream, the library
adds its Context ID prefix and forwards UDP payloads through
`send_datagram/3`.

### Capsule Protocol (RFC 9297 §3.2)

RFC 9297 also defines a reliable framing for the request stream body
itself — capsules. A capsule is `Type(varint) | Length(varint) | Value`
and is the channel CONNECT-UDP uses for session-level signalling
distinct from unreliable datagrams.

`quic_h3_capsule` is a primitive codec; it does not own the request
stream body. Buffer bytes as they arrive and feed them to `decode/1`
until the result is no longer `{more, _}`:

If the stream ends in the middle of a capsule, treat the message as malformed
(RFC 9297 Section 3.3): the codec only answers that it needs more bytes.

```erlang
Encoded = quic_h3_capsule:encode(16#00, <<"payload">>),
{ok, {Type, Value, Rest}} = quic_h3_capsule:decode(iolist_to_binary(Encoded)).
```

Registered capsule type constants are in `include/quic_h3.hrl`:
`?H3_CAPSULE_DATAGRAM` (`0x00`) and `?H3_CAPSULE_LEGACY_DATAGRAM`
(`0xff37a0`). Unknown types are returned as their varint value so
extensions can claim their own codepoints.

`decode/1` returns `{more, N}` where `N` is exact only when the value is
short. It is `1` while the type or length varint is incomplete, so keep
feeding bytes instead of waiting for exactly `N`. A peer can announce a
length up to 2^62-1, which gives you `{more, Huge}` rather than an
error, so bound the buffer yourself.

Nothing inside this library calls the codec; it is here for extension
libraries. `erlang_masque` wraps it as `masque_capsule`, and the wire
format is identical to `h1_capsule` and `h2_capsule`, so the same
capsule stream can be framed over HTTP/1, HTTP/2 or HTTP/3.

### Building extension libraries

The primitives above are designed to support both WebTransport and
CONNECT-UDP (RFC 9298) as separate libraries. Here's which hook
each one relies on:

| Hook | WebTransport | CONNECT-UDP |
|------|--------------|-------------|
| Extended CONNECT (`enable_connect_protocol`) | `:protocol = webtransport` | `:protocol = connect-udp` |
| H3 datagrams (`h3_datagram_enabled`) | WT datagrams keyed by the CONNECT stream | UDP payloads keyed by the CONNECT stream + Context ID |
| Capsule codec (`quic_h3_capsule`) | `CLOSE_WEBTRANSPORT_SESSION`, `DRAIN_WEBTRANSPORT_SESSION` | RFC 9298 §3.5 DATAGRAM capsules |
| Bidi 0x41 claim (`stream_type_handler`) | `WT_BIDI_SIGNAL` on new peer-initiated bidi streams | not used — one extended-CONNECT bidi stream per session is all |
| Uni 0x54 claim (`stream_type_handler`) | `WT_STREAM` on new peer-initiated uni streams | not used |
| Per-connection owner (`connection_handler`) | Dedicated session manager per H3 connection | Dedicated session manager per H3 connection |
| Reset / STOP_SENDING (`stream_type_reset`, `stream_type_stop_sending`) | Propagates to WT stream FSM | Only fires on claimed streams, so unused by CONNECT-UDP |

A CONNECT-UDP server looks like:

```erlang
{ok, _} = quic_h3:start_server(udp_proxy, 443, #{
    cert => C, key => K,
    settings => #{enable_connect_protocol => 1},
    h3_datagram_enabled => true,
    connection_handler => fun(_) ->
        #{owner => spawn(fun udp_proxy_conn:loop/0)}
    end,
    handler => fun handle_connect_udp_request/5
}).
```

The per-connection owner process receives
`{quic_h3, Conn, {datagram, StreamId, Payload}}` and demultiplexes by
`StreamId` (= CONNECT request stream id). It decodes RFC 9298's
Context ID prefix out of `Payload`, then forwards the UDP bytes. Body
capsules on the same stream go through `quic_h3_capsule:decode/1`.
No `stream_type_handler` involvement at all.

A WebTransport server adds a `stream_type_handler` that claims uni
(`0x54`) and bidi (`0x41`) streams, mapping session-id bytes to its
own router. Same `connection_handler` + `h3_datagram_enabled`
pattern; the two extensions coexist on the same listener if needed.

### Messages to Owner

The connection owner process receives messages in the form `{quic_h3, Conn, Event}`.

#### Connection Events

| Event | Description |
|-------|-------------|
| `connected` | H3 connection established, SETTINGS exchanged |
| `goaway_sent` | GOAWAY sent, no new streams accepted |
| `{goaway, StreamId}` | GOAWAY received from peer |
| `{peer_address_changed, OldAddr, NewAddr}` | With `notify_peer_address => true`: the peer is now at `NewAddr`, which may not be validated yet. Sent before the requests that arrived with the move, and again if it goes back. An owner past `max_owner_queue` is told within 10 ms of catching up, so a request can come first |
| `{streams_available, bidi}` | With `notify_streams_available => true`: a request refused with `stream_limit` would now open. One message per refusal, none after GOAWAY |
| `{closed, Reason}` | Connection closed, carrying why: `normal` for a local close or a drained GOAWAY, `owner_down` when the owning process went away, `{h3_error, ErrorCode, Phrase}` for a protocol error, `{peer_closed, application, ErrorCode, Phrase}` when the peer closed with an error code (a peer closing with H3_NO_ERROR reads as `normal`), otherwise the reason the QUIC connection reported |
| `{error, ErrorCode, Phrase}` | Protocol error, sent just before the `closed` that follows it |
| `{session_ticket, Ticket}` | Resumption ticket from the server |
| `{early_data_rejected, StreamIds}` | Server refused 0-RTT; these streams must be retried. Their IDs are given to the next requests |

#### Request/Response Events

| Event | Description |
|-------|-------------|
| `{request, StreamId, Method, Path, Headers}` | Request received (server) |
| `{request, StreamId, Method, Path, Headers, EndStream}` | The same with `request_end_stream => true`. `EndStream` is `true` for a request without a body, and no `data` event follows it |
| `{response, StreamId, Status, Headers}` | Response headers received (client). `Status` is the parsed status, and `Headers` is the field section as it arrived, `:status` included. Do not prepend `Status` to `Headers`: the pseudo-header is already there, and two of one is a malformed response. Interim (1xx) responses come as this event too, up to 1 MiB of headers per request; past that the stream is reset with `H3_EXCESSIVE_LOAD` |
| `{data, StreamId, Data, Fin}` | Body data received |
| `{trailers, StreamId, Trailers}` | Trailers received |
| `{stream_reset, StreamId, ErrorCode}` | The peer reset the stream, or this side did for an error or a `cancel/2,3`. Nothing more comes for it. Sent to the process registered for the stream if there is one |
| `{stop_sending, StreamId, ErrorCode}` | The peer wants no more of what you send on the stream; it can still send its own side. Sent to the process registered for the stream if there is one |
| `{send_ready, StreamId}` | The send queue has drained after a write on `StreamId` was refused with `send_queue_full`; sent to the refused caller, not the owner |

#### Push Events

| Event | Description |
|-------|-------------|
| `{push_promise, PushId, RequestStreamId, Headers}` | Push promise received (client) |
| `{push_response, PushId, Status, Headers}` | Push response headers (client) |
| `{push_data, PushId, Data, Fin}` | Push response data (client) |
| `{push_complete, PushId}` | Push stream completed (client) |
| `{push_cancelled, PushId}` | Push was cancelled, or given up because its response was malformed or too large (client) |

#### Extension Stream Events

Emitted only when a `stream_type_handler` has claimed the stream — see
[Extension Streams](#extension-streams-stream_type_handler) above.

| Event | Description |
|-------|-------------|
| `{stream_type_open, uni, StreamId, VarintType}` | Extension claimed a new uni stream |
| `{stream_type_data, uni, StreamId, Data, Fin}` | Raw bytes on a claimed stream |
| `{stream_type_closed, uni, StreamId}` | Peer closed a claimed stream |

#### HTTP Datagram Events (RFC 9297)

Emitted only when `h3_datagram_enabled => true` was negotiated by both
sides — see [HTTP Datagrams (RFC 9297)](#http-datagrams-rfc-9297) above.

| Event | Description |
|-------|-------------|
| `{datagram, StreamId, Payload}` | H3 datagram delivered on the given request stream |

#### Error Events

| Event | Description |
|-------|-------------|
| `{stream_reset, StreamId, ErrorCode}` | The stream was reset, by the peer or by this library. `H3_EXCESSIVE_LOAD` (0x0107) means a request body crossed `max_buffered_body`; `H3_REQUEST_CANCELLED` (0x010c) follows `quic_h3:cancel/2,3`; other codes come from a protocol error on the stream |
| `{stop_sending, StreamId, ErrorCode}` | Peer sent STOP_SENDING; stop writing to the stream |

Both go to the stream handler registered with `set_stream_handler/3,4`
if there is one, otherwise to the connection owner. A stream is reported
once, whoever reset it, and its handler registration is dropped with it. The transport
answers a STOP_SENDING with a RESET_STREAM carrying the same code, so
the peer hears `{stream_reset, ...}` in turn.

A request handler hears neither when no process registered for its
stream, and is stopped instead with the exit reason `{shutdown, Event}`,
Event being the `stream_reset` or `stop_sending` tuple above. A handler
that hands its stream to another process with `set_stream_handler/3,4`,
as a WebSocket or WebTransport upgrade does, keeps running, and that
process is told. The same happens
when this library resets the stream for an error, and, with reason
`{shutdown, connection_closed}`, when the peer closes the connection.
A handler that cancels its own stream with `cancel/2,3` or closes the
connection keeps running.

After a STOP_SENDING, `send_response/4`, `send_data/4` and the other
response calls on the stream return `{error, stream_closed}`, or
`{error, unknown_stream}` once the request has ended too. A process
registered for the stream still gets the rest of the request body, since
a client may stop the response and go on sending. When none is, and the
server has a request handler, the body is dropped and the client is asked
to stop sending it. A request whose STOP_SENDING arrived before it was
dispatched starts no handler; the connection owner gets the `request` and
`stop_sending` events. It gets neither for a request that was complete and
still waiting for SETTINGS (`defer_requests_until_settings`).

## Module Internals

### quic_h3_connection.erl

Core gen_statem implementing the HTTP/3 connection state machine.

**State Machine:**

```
              ┌────────────────┐
              │  awaiting_quic │
              └───────┬────────┘
                      │ QUIC connected
                      ▼
              ┌────────────────┐
              │  h3_connecting │
              └───────┬────────┘
                      │ SETTINGS exchanged
                      ▼
              ┌────────────────┐
      ┌───────│   connected    │───────┐
      │       └────────────────┘       │
      │ goaway sent              goaway received
      ▼                                ▼
┌─────────────┐                ┌───────────────┐
│ goaway_sent │                │goaway_received│
└──────┬──────┘                └───────┬───────┘
       │                               │
       └───────────┬───────────────────┘
                   ▼
              ┌─────────┐
              │ closing │
              └─────────┘
```

**Critical Streams:**

The connection manages three critical unidirectional streams:

| Stream | Purpose |
|--------|---------|
| Control | SETTINGS, GOAWAY, MAX_PUSH_ID frames |
| QPACK Encoder | Dynamic table update instructions |
| QPACK Decoder | Header acknowledgments |

**State Record Fields:**

| Field | Description |
|-------|-------------|
| `quic_conn` | Underlying QUIC connection pid |
| `role` | `client` or `server` |
| `owner` | Owner process pid |
| `local_settings` | Our HTTP/3 settings |
| `peer_settings` | Peer's HTTP/3 settings |
| `streams` | Map of active request streams |
| `push_streams` | Map of active push streams (server) |
| `blocked_streams` | Streams waiting for QPACK instructions |

### quic_h3_frame.erl

Frame encoding and decoding (RFC 9114 Section 7.2).

**Exports:**

| Function | Description |
|----------|-------------|
| `encode/1` | Encode any frame type |
| `encode_data/1` | Encode DATA frame |
| `encode_headers/1` | Encode HEADERS frame |
| `encode_settings/1` | Encode SETTINGS frame |
| `encode_goaway/1` | Encode GOAWAY frame |
| `encode_push_promise/2` | Encode PUSH_PROMISE frame |
| `encode_max_push_id/1` | Encode MAX_PUSH_ID frame |
| `encode_cancel_push/1` | Encode CANCEL_PUSH frame |
| `decode/1` | Decode single frame |
| `decode_all/1` | Decode all frames from buffer |
| `decode_stream_type/1` | Decode unidirectional stream type |
| `default_settings/0` | Get default HTTP/3 settings |
| `setting_to_id/1` | Numeric id of a setting atom (`wt_enabled` is the draft-17 codepoint, `wt_enabled_draft15` the draft-15 one) |

**Frame Types:**

| Type | Code | Description |
|------|------|-------------|
| DATA | 0x00 | Body data |
| HEADERS | 0x01 | QPACK-encoded headers |
| CANCEL_PUSH | 0x03 | Cancel a push |
| SETTINGS | 0x04 | Connection settings |
| PUSH_PROMISE | 0x05 | Push promise |
| GOAWAY | 0x07 | Graceful shutdown |
| MAX_PUSH_ID | 0x0D | Maximum push ID |

### quic_h3.hrl

Constants and record definitions.

**Key Records:**

```erlang
-record(h3_stream, {
    id :: non_neg_integer(),
    type :: request | push,
    state :: idle | open | half_closed_local | half_closed_remote | closed,
    method :: binary() | undefined,
    path :: binary() | undefined,
    headers = [] :: [{binary(), binary()}],
    trailers = [] :: [{binary(), binary()}],
    status :: non_neg_integer() | undefined,
    frame_state :: expecting_headers | expecting_data | expecting_trailers | complete
}).
```

**Settings Constants:**

| Constant | Value | Description |
|----------|-------|-------------|
| `H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY` | 0x01 | QPACK dynamic table size |
| `H3_SETTINGS_MAX_FIELD_SECTION_SIZE` | 0x06 | Max header block size |
| `H3_SETTINGS_QPACK_BLOCKED_STREAMS` | 0x07 | Max blocked streams |
| `H3_SETTINGS_ENABLE_CONNECT_PROTOCOL` | 0x08 | Enable CONNECT protocol |

**Error Codes:**

| Constant | Value | Description |
|----------|-------|-------------|
| `H3_QPACK_DECOMPRESSION_FAILED` | 0x200 | QPACK decompression error |
| `H3_QPACK_ENCODER_STREAM_ERROR` | 0x201 | Encoder stream error |
| `H3_QPACK_DECODER_STREAM_ERROR` | 0x202 | Decoder stream error |

## Testing Guide

### Unit Tests (EUnit)

```bash
# Run all tests
rebar3 eunit

# Run specific test modules
rebar3 eunit --module=quic_h3_tests              # API tests
rebar3 eunit --module=quic_h3_frame_tests        # Frame encode/decode tests
rebar3 eunit --module=quic_h3_compliance_tests   # RFC 9114 compliance tests
rebar3 eunit --module=quic_h3_push_tests         # Server push tests
```

### Property Tests (PropEr)

```bash
# Run all property tests
rebar3 proper

# Run H3 frame property tests
rebar3 proper --module=quic_h3_frame_prop_tests
```

### E2E Tests (Common Test)

E2E tests require Docker containers for interoperability testing.

**Start Docker services:**

```bash
# Start H3 server for client tests
docker compose -f docker/docker-compose.yml up h3-server -d

# Start push-enabled server
docker compose -f docker/docker-compose.yml up h3-push-server -d
```

**Run tests:**

```bash
# Client E2E tests against aioquic server
H3_SERVER_HOST=127.0.0.1 H3_SERVER_PORT=4435 rebar3 ct --suite=quic_h3_e2e_SUITE

# Server tests with aioquic clients
rebar3 ct --suite=quic_h3_server_SUITE

# h3spec conformance corpus, ported to deterministic EUnit tests
rebar3 eunit --module=quic_h3_compliance_tests
```

**Docker Services:**

| Service | Port | Purpose |
|---------|------|---------|
| h3-server | 4435/udp | HTTP/3 server for client tests |
| h3-push-server | 4436/udp | HTTP/3 server with push support |
| aioquic-h3-client | - | Client tool for server tests |

**Environment Variables:**

| Variable | Default | Description |
|----------|---------|-------------|
| `H3_SERVER_HOST` | 127.0.0.1 | H3 test server host |
| `H3_SERVER_PORT` | 4435 | H3 test server port |
| `H3_PUSH_ENABLED` | - | Set to `1` for push server |

### Certificates

Generate test certificates before running E2E tests:

```bash
./certs/generate_certs.sh
```

This creates:
- `certs/cert.pem` - Server certificate
- `certs/priv.key` - Server private key

## Usage Examples

### Simple Client

```erlang
%% Connect and make a request
{ok, Conn} = quic_h3:connect("example.com", 443, #{sync => true}),

Headers = [
    {<<":method">>, <<"GET">>},
    {<<":scheme">>, <<"https">>},
    {<<":path">>, <<"/">>},
    {<<":authority">>, <<"example.com">>}
],
{ok, StreamId} = quic_h3:request(Conn, Headers),

%% Receive response
receive
    {quic_h3, Conn, {response, StreamId, Status, RespHeaders}} ->
        io:format("Status: ~p~nHeaders: ~p~n", [Status, RespHeaders])
end,

%% Receive body
receive
    {quic_h3, Conn, {data, StreamId, Body, true}} ->
        io:format("Body: ~s~n", [Body])
end,

quic_h3:close(Conn).
```

### POST Request with Body

```erlang
{ok, Conn} = quic_h3:connect("example.com", 443, #{sync => true}),

Headers = [
    {<<":method">>, <<"POST">>},
    {<<":scheme">>, <<"https">>},
    {<<":path">>, <<"/api/data">>},
    {<<":authority">>, <<"example.com">>},
    {<<"content-type">>, <<"application/json">>}
],
{ok, StreamId} = quic_h3:request(Conn, Headers),

%% Send body
quic_h3:send_data(Conn, StreamId, <<"{\"key\":\"value\"}">>, true),

%% Handle response...
```

### Backpressure on a large body

`send_data/4` returns `{error, send_queue_full}` when the connection's send
queue is already at its ceiling. Nothing was written, so send the same
piece again once the connection has drained rather than treating it as a
failure. The ceiling is per connection, not per stream: a slow stream can
make writes on another stream of the same connection return
`send_queue_full`.

After a refusal, the process that made the call receives
`{quic_h3, Conn, {send_ready, StreamId}}` once the queue has drained below
half its ceiling, so you can wait for it instead of polling:

```erlang
send_body(Conn, StreamId, <<>>) ->
    quic_h3:send_data(Conn, StreamId, <<>>, true);
send_body(Conn, StreamId, Body) ->
    Size = min(byte_size(Body), 65536),
    <<Chunk:Size/binary, Rest/binary>> = Body,
    case quic_h3:send_data(Conn, StreamId, Chunk, Rest =:= <<>>) of
        ok ->
            send_body(Conn, StreamId, Rest);
        {error, send_queue_full} ->
            receive
                {quic_h3, Conn, {send_ready, StreamId}} -> send_body(Conn, StreamId, Body)
            after 30000 -> {error, timeout}
            end
    end.
```

`send_ready` is sent once per refusal episode, only to a process that was
refused, and also follows a refused `respond/5` or `send_trailers/3`.

### Simple Server

```erlang
Handler = fun(Conn, StreamId, Method, Path, Headers) ->
    case {Method, Path} of
        {<<"GET">>, <<"/">>} ->
            quic_h3:send_response(Conn, StreamId, 200, [
                {<<"content-type">>, <<"text/plain">>}
            ]),
            quic_h3:send_data(Conn, StreamId, <<"Hello, HTTP/3!">>, true);
        _ ->
            quic_h3:send_response(Conn, StreamId, 404, []),
            quic_h3:send_data(Conn, StreamId, <<"Not Found">>, true)
    end
end,

{ok, _} = quic_h3:start_server(my_server, 4433, #{
    cert => CertDer,
    key => KeyTerm,
    handler => Handler
}).
```

### Server Push

```erlang
Handler = fun(Conn, StreamId, <<"GET">>, <<"/page.html">>, _Headers) ->
    %% Push associated resources
    {ok, CssPushId} = quic_h3:push(Conn, StreamId, [
        {<<":method">>, <<"GET">>},
        {<<":scheme">>, <<"https">>},
        {<<":authority">>, <<"example.com">>},
        {<<":path">>, <<"/style.css">>}
    ]),

    %% Send push response
    ok = quic_h3:send_push_response(Conn, CssPushId, 200, [
        {<<"content-type">>, <<"text/css">>}
    ]),
    ok = quic_h3:send_push_data(Conn, CssPushId, CssContent, true),

    %% Send main response
    quic_h3:send_response(Conn, StreamId, 200, [
        {<<"content-type">>, <<"text/html">>}
    ]),
    quic_h3:send_data(Conn, StreamId, HtmlContent, true)
end.
```

### Client Receiving Push

```erlang
{ok, Conn} = quic_h3:connect("example.com", 443, #{sync => true}),

%% Enable server push
ok = quic_h3:set_max_push_id(Conn, 10),

%% Make request
{ok, _StreamId} = quic_h3:request(Conn, Headers),

%% Handle events
loop(Conn) ->
    receive
        {quic_h3, Conn, {response, StreamId, Status, Headers}} ->
            io:format("Response ~p: ~p~n", [StreamId, Status]),
            loop(Conn);
        {quic_h3, Conn, {push_promise, PushId, _ReqStreamId, Headers}} ->
            io:format("Push promised: ~p -> ~p~n", [PushId, Headers]),
            loop(Conn);
        {quic_h3, Conn, {push_response, PushId, Status, _Headers}} ->
            io:format("Push ~p response: ~p~n", [PushId, Status]),
            loop(Conn);
        {quic_h3, Conn, {push_data, PushId, Data, true}} ->
            io:format("Push ~p complete: ~p bytes~n", [PushId, byte_size(Data)]),
            loop(Conn);
        {quic_h3, Conn, {closed, _}} ->
            done
    end.
```

## Benchmarks

`test/quic_h3_bench.erl` exercises five sub-benchmarks against an
in-process server. Run via:

```bash
rebar3 as test shell
1> quic_h3_bench:run().
```

Latest run on Erlang/OTP 28, Apple M-series, loopback (single-core
loopback path; numbers are not network-representative and meant for
relative comparison across changes):

| Benchmark         | Result                                        |
|-------------------|-----------------------------------------------|
| connection_setup  | 100 iterations, p50 2.5 ms, p99 3.0 ms        |
| latency           | 1000/1000 GETs, p50 149 µs, p99 266 µs        |
| throughput        | 5 MiB POST + 5 MiB echo in 219 ms (45.7 MB/s) |
| concurrent        | 50/50 streams in 6 ms (8333 streams/s)        |
| qpack             | small encode 0.9 µs, large 33.8 µs, decode 36.9 µs |

Individual benchmarks can be invoked directly:

```erlang
quic_h3_bench:latency(1000).         % N requests on one connection
quic_h3_bench:throughput(5242880).   % POST + echo of N bytes
quic_h3_bench:concurrent(100).       % N in-flight streams
quic_h3_bench:connection_setup(100). % N fresh connections
quic_h3_bench:qpack_bench().         % header (de)compression micro-bench
```
