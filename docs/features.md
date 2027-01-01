# erlang_quic Features

## Core Protocol (RFC 9000)

### Connection Management
- [x] Connection establishment with TLS 1.3 handshake
- [x] Connection close (immediate and draining states)
- [x] Idle timeout enforcement (configurable via `idle_timeout` option)
- [x] Lazy idle and keep-alive timers: armed once and re-armed only when they
  fire, using the `last_activity` timestamp, so steady-state traffic does not
  cancel and reschedule a timer on every packet
- [x] Version negotiation: server emits a Version Negotiation packet for an unknown version; a client that receives one and shares no version closes with `{version_negotiation, Versions}` (RFC 9000 §6.2)
- [x] Retry packets for address validation
- [x] IPv6 client connections: hostname, IP-literal (bracketed or bare), or `inet:ip_address()` tuple host
- [x] Happy Eyeballs v2 (RFC 8305): dual-stack hostnames race IPv6-first, with `happy_eyeballs`, `family`, `connection_attempt_delay` and `connect_timeout` options on `quic:connect/4`
- [x] Latency spin bit (RFC 9000 §17.4) with `spin_bit => true | false`
- [x] NEW_TOKEN frame dispatch (server rejects peer-received tokens per §8.1.3); client caches received tokens keyed by `{Host, Port}` and reuses them in the Initial of the next connect to the same endpoint
- [x] Stateless reset (RFC 9000 §10.3): listener emits resets for orphan packets; per-connection `NEW_CONNECTION_ID` tokens share the listener's HMAC secret so they match orphan-path tokens
- [x] Server-side address validation (RFC 9000 §8.1) with the `address_validation` option of `quic:start_server/3`. With `always`, the listener answers a client Initial without a token with a Retry packet carrying an encrypted retry token; an Initial carrying a valid token skips the Retry and spawns a connection that echoes `retry_source_connection_id`. With `never`, the default, a busy server still sends a Retry to a client without a token: past `max_unvalidated_connections` (default 1024), or at `max_connections` while a client with a validated address would still fit. A function of the client's `{IP, Port}` returning a boolean lets the server decide per Initial without a valid token. The server issues a NEW_TOKEN after the handshake so the next reconnect skips the Retry

### Streams
- [x] Bidirectional streams (client and server initiated)
- [x] Unidirectional streams
- [x] Stream prioritization (RFC 9218) with 8 urgency levels
- [x] Incremental delivery flag support
- [x] RESET_STREAM_AT extension (draft-ietf-quic-reliable-stream-reset-11)
- [x] A stream's writes are sent in the order they were made: a write waits behind the data its stream still has in the send queue, so a FIN sent on its own does not overtake it
- [x] A peer-initiated stream is opened by whichever frame names it first, MAX_STREAM_DATA included (RFC 9000 Section 3.2)

### Flow Control
- [x] Connection-level flow control (MAX_DATA)
- [x] Stream-level flow control (MAX_STREAM_DATA)
- [x] MAX_STREAMS limits (bidirectional and unidirectional)
- [x] HTTP/3 server connections served by one process: `handler => none` on `quic_h3:start_server/3` and `accept/2`
- [x] HTTP/3 receive backpressure: `flow_control => manual` on `quic_h3:set_stream_handler/4` or `quic_h3:request/3`, credit returned with `quic_h3:consume/3`

### Packet Handling
- [x] Initial, Handshake, and 1-RTT packet types
- [x] Short header (1-RTT) packets
- [x] Packet number encoding (1-4 bytes)
- [x] Packet number reconstruction per RFC 9000 Appendix A
- [x] Coalesced packets
- [x] Frame coalescing (ACK + small stream data in single packet)
- [x] ACK frequency extension (draft-ietf-quic-ack-frequency-14, the latest revision, expired 2026-08-09 while the working group prepares its write-up): every connection advertises `min_ack_delay` (1 ms) and follows the peer's ACK_FREQUENCY and IMMEDIATE_ACK; with BBR it also asks a peer that advertised `min_ack_delay` for fewer ACKs in steady state. PTO probes, PMTU probes and the first packet after a client migration carry IMMEDIATE_ACK to such a peer
- [x] HTTP/3 response HEADERS coalesced with the first DATA frame so the
  response headers and first body bytes ride in one 1-RTT packet (a large
  body still fragments; only the standalone HEADERS packet is removed)

### Connection Migration (RFC 9000 Section 9)
- [x] PATH_CHALLENGE / PATH_RESPONSE validation
- [x] Active connection migration (`quic:migrate/1`, `quic:migrate/2`)
- [x] Preferred address handling (RFC 9000 Section 9.6)
- [x] Server-side address change detection (NAT rebinding and active migration), told to the owner with `notify_peer_address => true`
- [x] Congestion control reset on path change (RFC 9002 Section 9.4)
- [x] Per-path connection IDs, bound before the path's first packet, with the
  replaced one retired (RFC 9000 Section 9.5). A migration with no unused CID
  is refused rather than reusing one: `quic:migrate/1,2` returns
  `{error, no_available_connection_id}`. So is one made while twice
  `active_connection_id_limit` retired CIDs still await acknowledgement
  (RFC 9000 Section 5.1.2)
- [x] `disable_active_migration` transport parameter support
- [x] Path validation timeout with retry (3 * PTO, up to 3 attempts)
- [x] At most three times the bytes received sent to an address that is not
  validated yet (Section 9.3.1)
- [x] Packets sent on the old path do not count for the new path's congestion
  control and RTT (Section 9.4)
- [x] A new address validation token once a new address is validated (Section 9.3)

How the rules on connection IDs apply (Section 9.5):

- A client that a NAT moves keeps sending to the same connection ID of the
  server. It is then followed under the ID it had, whether it gave spare ones
  or not. The address it left is challenged under that ID as well (Section
  9.3.3).
- A client that also changed its own connection ID is followed only under one
  the server has not used at another address. If it gave none, the server stays
  at the old address until it does (Section 9.3).
- The same holds when the server goes back to an earlier address or on to its
  preferred one, and when a client moves to that one: with no ID for it, nothing
  is sent there until the peer gives one.
- An address that did not answer in time keeps its ID, for a client that is
  there after all, until the client is heard at the address the server went back
  to. The ID is retired then.
- `quic:migrate/1,2` ends the probes sent from the port the client leaves, and
  retires their IDs. The preferred address is probed again from the new port, once
  the server has given an ID for it.
- An ID is never used from two addresses of the server.

A packet can hold any number of PATH_CHALLENGE frames, though a peer has no
reason to send more than one (Section 8.2.1). The first 64 are answered, in one
packet, and while the congestion window is full only the two latest answers
wait. The excess is dropped, which Section 21.9 allows (erratum 8875).

Where a server differs from RFC 9000:

- **A NAT moves the client just as it takes up the server's connection ID.** In
  the handshake a client goes from the ID it made up to the one the server chose
  (Section 7.2). If its address changes with that same packet, the server follows
  it under the client ID in use. Section 9.5 allows that only for packets that
  carry the same ID as before. The client cannot give another ID before the
  handshake is complete, so the handshake would time out otherwise. Any other
  change of ID in the handshake is not followed.
- **The server waits for the client's own answer before it moves to the
  preferred address.** Section 9.6.2 has it move once the path is validated and a
  newer packet has come there. There is no way back after that, so the server
  moves only when the client answered from there, under the connection ID it
  moved with. An answer that comes in elsewhere validates the path (Section
  8.2.3), and the next packet to the preferred address is challenged again. A
  client that answers where it was asked, as Section 8.2.2 requires, sees no
  difference; one that changes its ID in between moves about a round trip later.
- **The preferred address is on the port of a listener bound to all
  addresses.** Such a socket does not tell which address a packet was sent to.
  The server then does not see the client move to the preferred address: it does
  not validate that path or answer from there, and does not drop newer packets
  at the old address (Section 9.6.2). Give the preferred address a port of its
  own, or bind the listener to its address.

### Connection ID Management
- [x] Multiple connection IDs
- [x] NEW_CONNECTION_ID frames
- [x] RETIRE_CONNECTION_ID frames
- [x] Active connection ID limit

## Loss Detection & Congestion Control (RFC 9002)

### Loss Detection
- [x] Packet loss detection
- [x] Bytes in flight count the packets that are ack-eliciting or carry PADDING
  (Section 2), a client's padded ACK-only Initial included; the loss tracker
  and the congestion controller count the same packets. Packets that are not
  ack-eliciting are never held back by the congestion window (Section 7)
- [x] Per-packet-number-space recovery (RFC 9002 Appendix A): each space keeps
  its own sent packets and loss state, while the RTT estimate, the probe
  backoff and bytes in flight stay connection-wide
- [x] Probe timeout (PTO), armed for one space at a time and probing at that
  encryption level. The application space is not armed until the handshake is
  confirmed (Section 6.2.1), an endpoint over its anti-amplification limit arms
  nothing, and a client with nothing in flight and an unvalidated address arms
  the anti-deadlock probe
- [x] Packet number space discard on key discard (Section 6.4), removing those
  packets from both the loss tracker and the congestion controller
- [x] Handshake packets are admitted against the congestion window like any
  other (Section 7). A refusal holds the frames rather than the encoded packet,
  so no packet number is spent, and probes are exempt
- [x] Recovery and congestion state reset on Retry (Section 6.3), preserving the
  data to resend and the controller's configuration
- [x] RTT measurement (smoothed RTT, RTT variance)

The probe interval doubles on each expiration with no ceiling (RFC 9002
Section 6.2.1); the idle timeout bounds how long recovery can last. The timers
that wait three PTOs (draining, discarding old keys, path validation) use the
PTO without its backoff. Time-threshold loss detection runs on acknowledgement
rather than from its own timer.

### Congestion Control
- [x] Pluggable congestion control behavior
- [x] NewReno (default, RFC 9002)
- [x] CUBIC (RFC 9438)
- [x] BBR (Bottleneck Bandwidth and RTT), asking the peer for fewer ACKs in steady state through the ACK frequency extension
- [x] HyStart++ slow start (RFC 9406) for all algorithms
- [x] Slow start with improved exit detection
- [x] Congestion avoidance
- [x] Recovery on packet loss
- [x] Persistent congestion detection (RFC 9002 Section 7.6.2): two lost
  ack-eliciting packets sent after the first RTT sample, more than the Section
  7.6.1 duration apart (the PTO without its exponential backoff, times 3), with
  no packet sent between them acknowledged. Another packet number space is
  known only by the newest packet it acknowledged, so its acknowledgments end
  the period conservatively
- [ ] ECN: packets are sent without ECT, so the ECN counts in a peer's
  ACK_ECN frames are ignored (RFC 9000 Section 13.4.2.1)
- [x] Packet pacing (RFC 9002 Section 7.7) to prevent bursts
- [x] RTT-based flow control auto-tuning

## Path MTU Discovery (RFC 8899 - DPLPMTUD)

- [x] Binary search probing for optimal MTU
- [x] Integration with peer's `max_udp_payload_size` transport parameter
- [x] Black hole detection and recovery
- [x] Automatic MTU reset on connection migration
- [x] Periodic re-probing for MTU increases
- [x] Congestion control integration (updates cwnd-related parameters)

## TLS 1.3 Integration (RFC 9001)

### Handshake
- [x] Full TLS 1.3 handshake
- [x] ALPN negotiation
- [x] Transport parameters exchange
- [x] Certificate verification
- [x] HelloRetryRequest (RFC 9846 §4.2.4)

### Key-exchange groups
- [x] x25519 (default)
- [x] secp256r1, secp384r1 (opt-in via `groups`)
- [x] x25519mlkem768 post-quantum hybrid (draft-ietf-tls-ecdhe-mlkem;
      opt-in via `groups`, needs the ML-KEM APIs in `crypto`, OTP 28.1+)
- [x] Multi-group `key_share` + `supported_groups` negotiation
- [ ] secp521r1, x448 (constants only; see Roadmap)

### Signature algorithms
- [x] ECDSA secp256r1-SHA256, secp384r1-SHA384
- [x] RSA-PSS-RSAE SHA256/384/512
- [x] Ed25519
- [x] Per-handshake `signature_algorithms` negotiation (`signature_algs`)
- [ ] Ed448, ECDSA secp521r1-SHA512 (constants only; see Roadmap)

### Encryption
- [x] AES-128-GCM cipher suite
- [x] AES-256-GCM cipher suite
- [x] ChaCha20-Poly1305 cipher suite
- [x] Header protection
- [x] Key derivation (HKDF)

### Key Management
- [x] Initial secrets derivation
- [x] Handshake secrets
- [x] Application secrets
- [x] Key updates (RFC 9001 Section 6). A new update waits three probe timeouts after the previous one is confirmed (Section 6.5); the update forced by the AEAD confidentiality limit does not wait (Section 6.6)
- [x] Keys are dropped when their use ends: Initial and Handshake keys, 0-RTT keys, and the previous generation of a key update (RFC 9001 Sections 4.9 and 6.5)

### Session Resumption
- [x] Session tickets (NewSessionTicket)
- [x] PSK-based resumption
- [x] 0-RTT early data
- [x] A server accepts a ticket for the lifetime it advertised (24 hours), not longer
- [x] Resuming extends a certificate handshake for 7 days at most, and not past the end of the client's certificate; after that the server does a full handshake (RFC 9846 Section 4.7.1). `quic:peercert/1` returns the client's certificate on a resumed connection too
- [x] The same limit on the client, with the server's certificate when `verify` is on: an older ticket is not offered
- [x] A HelloRetryRequest is the rejection of 0-RTT: the owner gets `early_data_rejected` when it arrives (RFC 9001 Section 4.6.2)
- [x] After a Retry the client sends the same ClientHello again (RFC 9000 Section 17.2.5.3)

### External PSK (RFC 9846 §4.3.11)
- [x] `psk_dhe_ke` mode (forward-secret)
- [x] `psk_ke` mode (no DHE)
- [x] Server-side binder verification (constant-time)
- [x] Identity lookup via callback and/or static map
- [x] Cert + PSK coexistence on the same listener
- [x] Client downgrade protection

See [docs/PSK.md](PSK.md). Pending follow-ups tracked in the
[Roadmap](#roadmap) below.

## QUIC Version 2 (RFC 9369)

- [x] Version 2 (0x6b3343cf) support
- [x] Updated initial salt
- [x] Updated retry integrity tag key

## QUIC-LB Load Balancer Support (draft-ietf-quic-load-balancers-22)

- [x] Server ID encoding in Connection IDs for LB routing
- [x] Config rotation bits for LB coordination
- [x] Variable CID length support (1-20 bytes)
- [x] Two encoding algorithms:
  - Plaintext: Server ID visible in CID (no encryption)
  - Encrypted: AES-128-ECB, one pass when server ID and nonce are 16
    bytes, a four-pass Feistel network otherwise
- [x] LB-aware CID generation in listener and connection

## Reliable Stream Reset (draft-ietf-quic-reliable-stream-reset-11)

RESET_STREAM_AT allows resetting a stream while ensuring data up to a specified
offset is reliably delivered. Required for WebTransport where stream headers
must be received even if the stream is immediately reset.

### Features
- [x] Frame type 0x24 (RESET_STREAM_AT) encode/decode
- [x] Transport parameter negotiation (0x1d, and 0x17f7586d2cb571 for draft -07 peers)
- [x] Reliable delivery guarantee up to ReliableSize
- [x] Retransmission filtering (data beyond ReliableSize not retransmitted)
- [x] Validation: ReliableSize cannot exceed FinalSize
- [x] Validation: ReliableSize cannot be increased after initial reset
- [x] Validation: ErrorCode cannot change after initial reset

### Usage

```erlang
%% Enable in connection options (both client and server)
Opts = #{reset_stream_at => true, alpn => [<<"webtransport">>]},
{ok, Conn} = quic:connect(Host, Port, Opts, self()),

%% Send stream header (e.g., WebTransport session ID)
{ok, StreamId} = quic:open_stream(Conn),
ok = quic:send_data(Conn, StreamId, Header, false),

%% Reset stream but ensure header is delivered
ok = quic:reset_stream_at(Conn, StreamId, ErrorCode, byte_size(Header)).
```

When the peer stops the stream with STOP_SENDING, quic resets it by itself
with a reliable size of 0 (draft-ietf-quic-reliable-stream-reset-11 Section
5.4). Give the stream its reliable size up front and that reset keeps the
header too, as WebTransport needs:

```erlang
ok = quic:set_stream_reliable_size(Conn, StreamId, byte_size(Header)).
```

## API

### Connection
- `quic:connect/4` - Connect to server
- `quic:close/1,2,3` - Close connection (with optional app error code)
- `quic:peername/1` - Get peer address
- `quic:sockname/1` - Get local address
- `quic:peercert/1` - Get peer certificate
- `quic:server_name/1` - Get the server name (SNI) the client sent, on either side, once connected; `{error, no_server_name}` when it sent none
- `quic:set_owner/2` - Make another process the owner, the one that receives `{quic, Conn, _}` events, without waiting
- `quic:set_owner_sync/2` - The same, returning once the swap is done. A connection that is closing or gone returns `{error, closed}`; the current owner keeps the `{quic, Conn, {closed, Reason}}` it was sent. Events already delivered stay with the current owner; forwarding them after the call can put them behind newer ones, so give the final owner to `quic:connect/4` or the listener's `connection_handler` instead
- `quic:migrate/1,2` - Trigger connection migration (with optional timeout)
- `quic:has_early_keys/1` - Whether 0-RTT (early data) keys are held right now (false once 1-RTT keys are installed, RFC 9001 §4.9.3)
- `quic:early_data_accepted/1` - Whether the server accepted 0-RTT early data
- `quic_connection:key_update/1` - Start a key update. Returns `{error, handshake_not_confirmed}` before the handshake is confirmed, `{error, key_update_in_progress}` until the peer has confirmed the previous update, and `{error, key_update_too_soon}` for three probe timeouts after that

### Datagrams (RFC 9221)
- `quic:send_datagram/2` - Send unreliable datagram
- `quic:datagram_max_size/1` - Largest payload `send_datagram/2` accepts now, at the confirmed path MTU (0 if unsupported)
- `quic:datagram_stats/1` - Delivered / dropped / sent counters (backpressure); DATAGRAMs that arrive while the owner is behind are dropped

### HTTP Datagrams (RFC 9297)
- `quic_h3:send_datagram/3` - Send an HTTP datagram bound to a request stream
- `quic_h3:h3_datagrams_enabled/1` - Whether both sides negotiated support
- `quic_h3:max_datagram_size/2` - Largest payload per datagram for a given stream that can be sent now
- Owner event: `{quic_h3, Conn, {datagram, StreamId, Payload}}`
- Set `h3_datagram_enabled => true` on `connect/3` / `start_server/3` to enable.
  CONNECT-UDP (RFC 9298) builds on this in a separate library.

### Capsule Protocol (RFC 9297 §3.2)
- `quic_h3_capsule:encode/2` - Encode `Type | Length | Value` as an iolist
- `quic_h3_capsule:decode/1` - Decode one capsule, or report that more bytes are needed
- Constants in `include/quic_h3.hrl`: `?H3_CAPSULE_DATAGRAM` (`0x00`),
  `?H3_CAPSULE_LEGACY_DATAGRAM` (`0xff37a0`)
- A pure codec with no callers inside this library: extension libraries
  drive it. Same wire format as `h1_capsule` and `h2_capsule`.

### HTTP/3 Requests, Fields and Push
- `quic_h3:request/3` option `early_data` - On a resumed connection a request made before the handshake completes is sent as 0-RTT only when its method is GET, HEAD, OPTIONS or TRACE. Any other method waits for the handshake, and the call returns then (RFC 8470 Section 4). `early_data => true` sends it as 0-RTT anyway (default: false)
- Header form `{Name, Value, never_indexed}` - Accepted wherever headers are sent (`request/2,3`, `send_response/4`, `respond/5`, `send_trailers/3`, `push/3`, `send_push_response/4`). The field goes out as a QPACK never-indexed literal and stays out of the compression tables (RFC 9204 Section 7.1.3)
- `qpack_never_indexed` option on `quic_h3:connect/3`, `start_server/3` and `accept/2` - A field the peer sent as a never-indexed literal is delivered in the three-element form, to the owner and to the request handler (default: false, fields arrive as `{Name, Value}`)
- `quic_qpack:new/1` option `never_indexed` - The same for a bare QPACK decoder; `quic_qpack:encode/1,2,3` accepts the three-element form
- A pushed response, its trailers or a PUSH_PROMISE that arrives before the QPACK instructions it refers to waits for them, within `SETTINGS_QPACK_BLOCKED_STREAMS` and `max_buffered_body` (RFC 9204 Section 2.1.2)
- A malformed pushed response costs only that push: the client stops reading its stream with `H3_MESSAGE_ERROR`, sends CANCEL_PUSH and the owner gets `{quic_h3, Conn, {push_cancelled, PushId}}` (RFC 9114 Section 4.1.2)
- A `content-length` on a 1xx or 204 response, or on a 2xx response to CONNECT, is removed before sending (RFC 9110 Section 8.6)
- A malformed HTTP datagram closes the connection with `H3_DATAGRAM_ERROR` (RFC 9297 Section 2.1)

### HTTP/3 Extension Streams
- `quic_h3:open_bidi_stream/1,2` - Open a client-initiated bidi stream;
  with a non-negative `SignalType` varint the stream is pre-claimed and
  inbound bytes route as `{stream_type_data, bidi, ...}` owner messages
  instead of HTTP/3 request frames (e.g. WebTransport's `0x41`)
- `quic_h3:open_bidi_stream/3` - The same with
  `#{flow_control => manual}`: the peer may send one stream window past
  what the owner has consumed
- `stream_type_handler` option on `start_server/3` claims peer-initiated
  uni / bidi streams whose first varint matches a caller-supplied filter;
  returning `{claim, #{flow_control => manual}}` gives the stream manual
  receive credit from the moment it is claimed
- `quic_h3:consume/3` - Return credit on a manually claimed stream, counting
  the payload of its `stream_type_data` events
- Owner events: `{stream_type_open, Direction, StreamId, VarintType}`,
  `{stream_type_data, Direction, StreamId, Data, Fin}`,
  `{stream_type_closed, Direction, StreamId}`,
  `{stream_type_reset, Direction, StreamId, ErrorCode}`,
  `{stream_type_stop_sending, Direction, StreamId, ErrorCode}`
- Per-connection owner override via `connection_handler` callback on
  `start_server/3` for hosting many sessions on one listener
- `handler => none` on `start_server/3`, `accept/2` and in the
  `connection_handler` result - Start no process per request; the owner is
  sent the requests and their bodies, and returns credit with
  `quic_h3:consume/3`
- `request_end_stream` option in the same places - The owner gets
  `{request, StreamId, Method, Path, Headers, EndStream}`, and no empty
  final `data` event when `EndStream` is `true` (default: false)
- `quic_h3:accept/2` - Start HTTP/3 on a connection an `alpn_handler`
  routed by ALPN, so one listener serves HTTP/3 beside other protocols

### Streams
- `quic:open_stream/1` - Open bidirectional stream
- `quic:open_unidirectional_stream/1` - Open unidirectional stream
- `quic:send_data/4,5` - Send data on stream (`Fin = true` closes the send side)
- `quic:send_data_async/4` - Send without waiting for the connection process
- `quic:set_stream_flow_control/3` - `auto` or `manual` receive credit for a stream
- `quic:consume/3` - Return receive credit on a `manual` stream
- `quic:stop_sending/3` - Ask the peer to stop sending on a stream
- `quic:reset_stream/3` - Reset stream with error code
- `quic:reset_stream_at/4` - Reset stream with reliable delivery up to specified size
- `quic:set_stream_reliable_size/3` - Make the resets quic sends on its own for a stream (answering STOP_SENDING, a send deadline) RESET_STREAM_AT with this reliable size, capped at what was written, when the peer supports it
- `quic:notify_stream_acked/2` - Send the owner `{quic, Conn, {stream_acked, StreamId}}` once the peer has acknowledged all of the stream's data up to its FIN; not for a reset stream
- `quic:set_stream_priority/4` - Set stream priority (urgency, incremental)
- `quic:get_stream_priority/2` - Get stream priority

### Flow Control Accounting
- `quic_flow:new/0,1` - Create accounting state
- `quic_flow:can_send/2`, `on_data_sent/2`, `on_max_data_received/2`, `send_blocked/1` - Send side
- `quic_flow:on_data_received/2`, `should_send_max_data/1`, `generate_max_data/1` - Receive side
- `quic_flow:bytes_sent/1`, `bytes_received/1`, `send_limit/1`, `recv_limit/1`,
  `send_window/1`, `recv_window/1` - Queries
- Connection-level only, and it emits no frames. `quic_connection` does not
  use it: the flow control that runs on the wire is inline there, auto-tuned
  from the RTT and with per-stream limits.

### Server / Multi-Pool Server Management
- `quic:start_server/3` - Start named server pool
- `quic:stop_server/1` - Stop named server
- `quic:get_server_info/1` - Get server information
- `quic:get_server_port/1` - Get server listening port
- `quic:get_server_sockname/1` - Get server bound address (`{IP, Port}`)
- `quic:get_server_connections/1` - Get server connection PIDs
- `quic:which_servers/0` - List all running servers

### Load Balancer (draft-ietf-quic-load-balancers-22)
- `quic_lb:new_config/1` - Create LB configuration from options map
- `quic_lb:new_cid_config/1` - Create CID generation configuration
- `quic_lb:generate_cid/1` - Generate CID with encoded server_id
- `quic_lb:decode_server_id/2` - Extract server_id from CID
- `quic_lb:is_lb_routable/1` - Check if CID has valid LB routing bits
- `quic_lb:get_config_rotation/1` - Get config rotation bits from CID
- `quic_lb:expected_cid_len/1` - Calculate expected CID length from config

### Options
- `idle_timeout` - Connection idle timeout in milliseconds (0 to disable). It also bounds the handshake as a whole: a handshake that has not completed within it from its start is closed, and the owner gets `{closed, handshake_timeout}`
- `max_data` - Connection-level flow control limit
- `max_stream_data_bidi_local` - Stream-level limit for streams we open
- `max_stream_data_bidi_remote` - Stream-level limit for streams the peer opens
- `max_stream_data_uni` - Stream-level limit for unidirectional streams
- `max_receive_window` - Largest window the receive limits grow to (default: 8 MiB, minimum: 16 KiB)
- `max_owner_queue` - Receive and stream credit wait, and DATAGRAMs are dropped, while the owner's mailbox holds more messages than this (default: 1000, or `infinity`). Session tickets are dropped too. For HTTP/3 it also counts for the owner of the HTTP/3 connection, and new streams wait for it
- `max_datagram_frame_size` - Max datagram size to accept (0 = disabled, default: 0)
- `datagram_recv_queue_len` - Bounded receive queue for inbound datagrams (default: `infinity`; drops oldest on overflow, tracked via `datagram_stats/1`)
- `reset_stream_at` - Enable RESET_STREAM_AT extension (default: false)
- `notify_streams_available` - After `quic:open_stream/1` or `quic:open_unidirectional_stream/1` is refused with `stream_limit`, the owner receives `{quic, Conn, {streams_available, bidi | uni}}` once the peer's MAX_STREAMS lets an open succeed again, one message per refusal (default: false). `quic_h3:connect/3` and `quic_h3:start_server/3` take it too and pass on `{quic_h3, Conn, {streams_available, bidi}}`
- `notify_peer_address` - The owner receives `{quic, Conn, {peer_address_changed, OldAddr, NewAddr}}` each time the address packets are sent to changes: a NAT rebinding, a migration, or the return to the old address when the new one does not validate (RFC 9000 Section 9.3; default: false). It comes before the stream data and datagrams that arrived with the move; an owner past `max_owner_queue` is told once it has caught up, of the latest address only. `NewAddr` may not be validated yet. `quic_h3:connect/3` and `quic_h3:start_server/3` take it too and pass on `{quic_h3, Conn, {peer_address_changed, OldAddr, NewAddr}}`
- `stream_reset_final_size` - The owner's notice of a peer's reset is `{stream_reset, StreamId, ErrorCode, FinalSize}` instead of `{stream_reset, StreamId, ErrorCode}`, `FinalSize` being the RESET_STREAM or RESET_STREAM_AT final size (default: false). `quic_h3` sets it on the connections it owns
- `active_connection_id_limit` - How many of the peer's connection IDs to hold,
  counting the handshake CID (default: 2, or 6 on a server that sets
  `preferred_ipv4` or `preferred_ipv6`). Advertised to the peer and enforced
  on inbound NEW_CONNECTION_ID; exceeding it closes with
  CONNECTION_ID_LIMIT_ERROR
- `alpn` - ALPN protocols list
- `verify` - Server certificate verification on the client (default: `true`; verifies the CertificateVerify signature, the chain, and the hostname). The hostname check follows RFC 9525: it matches the subjectAltName only, never the subject CN, and a wildcard SAN such as `*.example.com` matches one leftmost label, so `host.example.com` but not `example.com` or `a.b.example.com`. Set `false` to accept any certificate, e.g. a self-signed test server; the server must still prove with its CertificateVerify that it holds the key of the certificate it presents.
- `cacerts` - Trust anchors for chain validation, as a list of DER-encoded certificates. On a client, for the server's chain (default: the operating system trust store). On a server that asks for client certificates, for the client's chain: required there, with `cacertfile` as the alternative, and the start fails with `{error, client_auth_needs_cacerts}` without either
- `require_client_cert` - On a server: ask the client for a certificate and refuse one that sends none (`certificate_required`), whatever `verify` says (default: `false`). A server with `verify => true` (or `verify_peer`) alone asks for a certificate, validates one if sent, and still accepts a client without one. A server takes `true`, `false`, `verify_peer`, `verify_none` and `none` for `verify`; any other value fails the start with `{error, {bad_option, verify}}`, and so does `ssl`'s `fail_if_no_peer_cert`, for which this is the option to use. `quic:peercert/1` returns the client's DER leaf once validated. A client certificate with an Extended Key Usage must list `clientAuth`, and one with a Key Usage must set `digitalSignature`
- `cacertfile` - Path to a PEM file holding those anchors, read once when the connection or server starts. Ignored when `cacerts` is given; an unreadable file, or one with no certificate in it, fails the call
- `preferred_ipv4` - Server preferred IPv4 address
- `preferred_ipv6` - Server preferred IPv6 address
- `pool_size` - Number of listener processes for server pools (default: 1)
- `connection_handler` - Callback for handling new connections
- `alpn_handler` - On a server, `fun((Conn, Alpn) -> {ok, Owner} | {error, Reason})` called in the connection process once the ClientHello has negotiated `Alpn`, before any stream data; `Owner` becomes the connection's owner. An error, a bad result or an exception fails the handshake with `handshake_failure`. Not called when no ALPN is negotiated. A value that is not a fun of arity 2 fails `quic:start_server/3` with `{error, {invalid_alpn_handler, Value}}`
- `monitor_owner` - Stop the connection with `{shutdown, owner_down}` and send CONNECTION_CLOSE when its owner process exits (default: `true` for accepted connections, `false` for client connections, which are linked to their caller unless supervised). Set `false` in the listener options to keep an accepted connection alive after its handler exits
- `lb_config` - QUIC-LB configuration map for load balancer routing
- `keep_alive_interval` - Keep-alive PING interval (`disabled`, `auto`, or milliseconds)
- `pmtu_enabled` - Enable Path MTU Discovery (default: true)
- `pmtu_max_mtu` - Maximum MTU to probe (default: 1500)
- `max_udp_payload_size` - Largest UDP payload this endpoint is willing to receive, advertised as the RFC 9000 §18.2 transport parameter (minimum 1200; default: what a 1500-byte path carries for the address family, 1472 over IPv4 and 1452 over IPv6)
- `recbuf` - UDP receive buffer size in bytes (default: 7MB)
- `sndbuf` - UDP send buffer size in bytes (default: 7MB)
- `server_send_batching` - Per-connection send batching on the server (default: true). On Linux + `socket_backend => socket` with UDP_SEGMENT, outgoing packets are coalesced into GSO super-datagrams via `sendmsg` cmsg; neutral on macOS / gen_udp. Set to `false` to fall back to direct `gen_udp:send/4`. When the kernel accepts the option but refuses the segmented sends (EIO on a device without transmit checksum offload, on Linux before 6.11), the batch goes out packet by packet, the socket stops using GSO and one `gso_disabled` warning is logged
- `hibernate_after` - Hibernate an idle connection process after this many milliseconds, running a fullsweep so handshake garbage is not pinned to a heap that never collects (default: 5000). With `infinity` an idle connection does not hibernate, but it still runs one fullsweep five seconds after the handshake
- `fullsweep_after` - `fullsweep_after` spawn option of the connection process (default: the VM default). `0` keeps a mostly idle connection's heap close to its live data between hibernations, at the cost of more collector work during bulk transfers
- `min_bin_vheap_size` - `min_bin_vheap_size` of the connection process, in words, which the VM rounds up (default: the VM default, 46422). A connection that keeps more off-heap binary data alive than this, in a deep send queue for instance, does a major collection every other garbage collection and frees nothing by it (erlang/otp#11841). `2097152` (16 MiB on a 64-bit VM) covers a full send queue; the connection can then hold up to that much dead binary data between collections
- `versions` - QUIC versions this connection also accepts, for RFC 9368 compatible version negotiation (default: the negotiated `version` alone)
- `ciphers` - TLS 1.3 cipher suites to offer or accept, in preference order (default: `[aes_128_gcm, aes_256_gcm, chacha20_poly1305]` on a CPU with AES instructions, `[chacha20_poly1305, aes_128_gcm, aes_256_gcm]` without them, per `/proc/cpuinfo`). A server honours a client that lists `chacha20_poly1305` first whenever its own list allows the suite, so a peer without AES hardware gets ChaCha from either side
- `max_burst_packets` - Packets allowed to leave per send drain, so a large queued write cannot monopolise the scheduler (default: 64)
- `ack_packet_tolerance` - Ack-eliciting packets received before a 1-RTT ACK is sent, the RFC 9000 section 13.2.1 decimation threshold (default: 2). A peer's ACK_FREQUENCY request replaces it for the connection
- `disconnect_timeout` - Milliseconds without a response from the peer before the connection is given up on, checked on its own timer (default: 16000). With `idle_timeout => 0` it bounds the handshake as a whole instead: a handshake that has not completed within it from its start is closed
- `pmtu_raise_interval` - Milliseconds between PMTU raise probes (default: 600000)
- `delivery_coalescing` - Merge consecutive same-stream `stream_data` deliveries of one receive pass into a single owner message (default: `false`). Arrival order across streams is preserved and a `stream_reset` never overtakes data delivered before it, but an owner that counts messages rather than bytes sees fewer of them

### PMTU Discovery
- `quic:get_mtu/1` - Get current effective MTU for a connection

## Erlang Distribution (quic_dist)

QUIC-based Erlang distribution protocol implementation.

### Features
- [x] Full distribution protocol over QUIC transport
- [x] TLS 1.3 encryption built-in (no separate SSL setup)
- [ ] Session resumption and 0-RTT between nodes. Every connection makes a full handshake
- [x] Multiple streams: control (urgency 0) + data (urgency 4-6)
- [x] Stream prioritization for tick/control messages
- [x] QUIC-level liveness detection (packet counts, not blocked by flow control)
- [x] Keep-alive PING frames for transport liveness
- [x] Backpressure mechanism for congestion control

### Modules
- `quic_dist` - Distribution protocol callbacks
- `quic_dist_controller` - Per-connection state machine
- `quic_dist_sup` - Distribution supervisor
- `quic_dist_tickets` - Session ticket storage, not used yet
- `quic_epmd` - EPMD replacement module
- `quic_dist_auth` - Optional auth-handshake behaviour

### Discovery Backends
- `quic_discovery_static` - Static node configuration
- `quic_discovery_dns` - DNS SRV-based discovery
- Custom backends via `quic_discovery` behaviour

### Distribution API
- `quic:get_stats/1` - Get packet, byte and loss counts, also used for liveness detection
- `quic:send_ping/1` - Send transport-level PING frame

### Extension Hooks
- `auth_callback` (default `undefined`): `{Mod, Fun}` or `fun/3` invoked
  on both sides after the QUIC handshake but before the dist_util
  handshake. Returning `{error, _}` closes the connection without the
  node ever joining. Returning `{ok, {authenticated_node, Node}}`
  refuses a peer whose dist node name is not `Node`. See
  `quic_dist_auth` and the Configuration
  Reference in `docs/QUIC_DIST.md`.
- `register_with_epmd` (default `false`): when `true`, the listener
  registers its port via the configured `epmd_module` so external
  tooling (e.g. `epmd -names`) can resolve the node.

## Roadmap

Tracked future work. Items here are not committed deliverables; they
mark known gaps that may land in a later release.

### TLS 1.3 external PSK follow-ups
- [ ] 0-RTT on external PSK. The server currently ignores `early_data`
  on PSK handshakes; full EndOfEarlyData state-machine support is
  deferred.
- [ ] `NewSessionTicket` on PSK-authenticated handshakes. Suppressed
  in v1 to avoid binding-identity ambiguity; revisit when a concrete
  use case appears.
- [ ] RFC 9258 PSK Importer. The current API consumes the secret as
  raw IKM; an importer layer would derive an `epsk -> psk` mapping
  bound to a target protocol/KDF.

### TLS 1.3 negotiation follow-ups
- [ ] secp521r1 / x448 key-exchange groups (constants defined; key
  generation and key_share wiring deferred).
- [ ] Ed448 / ECDSA secp521r1-SHA512 signature schemes (constants
  defined; sign/verify branches deferred).

## Interop Runner Compliance

All 10 QUIC Interop Runner test cases pass against the external runner.
The `Covered by` column says which of them `quic_interop_SUITE` also
checks here, so the table is not taken on trust:

| Test Case | Status | Covered by quic_interop_SUITE |
|-----------|--------|-------------------------------|
| handshake | Pass | yes |
| transfer | Pass | yes |
| retry | Pass | no |
| keyupdate | Pass | no, nothing exposes the key phase to assert on |
| chacha20 | Pass | yes |
| multiconnect | Pass | yes |
| v2 | Pass | yes |
| resumption | Pass | yes |
| zerortt | Pass | yes, early data sent, accepted and answered |
| connectionmigration | Pass | yes, data echoed over the new path |
