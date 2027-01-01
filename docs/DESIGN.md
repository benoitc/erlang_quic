# erlang_quic Design Document

This document describes the architecture and design of the erlang_quic implementation.

## Architecture Overview

The implementation is organized into the following module groups:

### Public API Layer

| Module | Responsibility |
|--------|----------------|
| `quic` | Main public API for client connections |
| `quic_listener` | Server-side listener for accepting connections |
| `quic_listener_sup` | Supervisor for pooled listeners with SO_REUSEPORT |

### Connection Layer

| Module | Responsibility |
|--------|----------------|
| `quic_connection` | Connection state machine (gen_statem) |
| `quic_stream` | Stream state management, standalone. The connection keeps its own `#stream_state{}` inline |

### Protocol Layer

| Module | Responsibility |
|--------|----------------|
| `quic_packet` | Packet encoding/decoding |
| `quic_frame` | Frame encoding/decoding |
| `quic_varint` | Variable-length integer encoding (RFC 9000 Section 16) |

### Cryptography Layer

| Module | Responsibility |
|--------|----------------|
| `quic_crypto` | Key derivation and transcript hashing |
| `quic_tls` | TLS 1.3 message building and parsing |
| `quic_keys` | Traffic key derivation |
| `quic_aead` | AEAD encryption/decryption and header protection |
| `quic_hkdf` | HKDF-based key expansion |

### Flow Control Layer

| Module | Responsibility |
|--------|----------------|
| `quic_flow` | Connection-level flow control accounting, standalone. The flow control that runs on the wire is inline in `quic_connection` |
| `quic_cc` | Congestion control behaviour and dispatch; NewReno, CUBIC and BBR live in `quic_cc_newreno`, `quic_cc_cubic`, `quic_cc_bbr` |
| `quic_loss` | Loss detection and recovery |
| `quic_ack` | ACK frame processing and generation |

### Session Layer

| Module | Responsibility |
|--------|----------------|
| `quic_ticket` | Session ticket storage and PSK derivation |

## Connection Lifecycle

```
                    ┌─────────┐
                    │  idle   │
                    └────┬────┘
                         │ send ClientHello
                         ▼
                  ┌──────────────┐
                  │ handshaking  │
                  └──────┬───────┘
                         │ receive server Finished
                         │ send client Finished
                         ▼
                  ┌──────────────┐
                  │  connected   │◄────────┐
                  └──────┬───────┘         │
                         │                 │ key update
                         │                 │ migration
                         └─────────────────┘
                         │ close/error
                         ▼
                  ┌──────────────┐
                  │   draining   │
                  └──────┬───────┘
                         │ drain timeout
                         ▼
                    ┌─────────┐
                    │ closed  │
                    └─────────┘
```

### State Descriptions

- **idle**: Initial state, preparing to connect
- **handshaking**: TLS 1.3 handshake in progress
- **connected**: Connection established, data transfer active
- **draining**: Connection closing, processing remaining packets
- **closed**: Connection terminated

## Connection Ownership

A connection sends its events, `{quic, Conn, _}`, to one process, its
owner. Ownership often moves while the connection is being set up, and
the peer can close the connection during that move. Read this before
you change any code that calls `quic:set_owner_sync/2`.

Two rules make a move safe:

- The connection tells its owner `{quic, Conn, {closed, Reason}}` when
  it starts closing, before it answers any later call. If a swap fails,
  the close reason is already in the old owner's mailbox.
- A connection that is closing (`draining`) or gone refuses a new owner
  with `{error, closed}`. Nothing is sent to the process that would have
  become the owner.

So the process that tried the swap still owns the connection's last
words: it takes the close reason from its own mailbox and reports it.
It must not treat the refusal as a crash, and must not hand back a
connection that has already closed.

Where ownership moves:

| Path | Code | Tests |
|---|---|---|
| A listener's `connection_handler` returns the owner, set before the first packet | `quic_listener`, in `assign_owner` | `quic_listener_tests` |
| HTTP/3 client and server give the connection to the HTTP/3 process | `quic_h3_connection:take_over/2`, called from `quic_h3`, with `hand_over` in `quic_connection` | `quic_hand_over_tests`, `quic_h3_connect_closed_tests`, `quic_h3_connect_race_tests` |
| Happy Eyeballs hands the winning attempt to the caller's owner | `quic_happy`, in `on_connected`, with `hand_over` in `quic_connection` | `quic_hand_over_tests`, `quic_happy_owner_error_tests` |
| The dist client controller takes its connection in `init/1` | `quic_dist_controller:init/1` | `quic_dist_auth_gate_tests` |

Events the connection sent to the old owner before the swap stay in
that owner's mailbox. Forwarding them after `set_owner_sync/2` can put
them out of order: from the swap on, the connection sends to the new
owner directly, and Erlang orders messages only between one sender and
one receiver, so a newer event can arrive ahead of an older one still
being forwarded. A stream's bytes then reach the new owner out of order.

`hand_over` in `quic_connection` moves a connection that is already
delivering. The old owner calls it, and the connection:

1. answers, then sends nothing while it waits;
2. receives from the old owner the events it already took and those
   left in its mailbox, in the order they arrived;
3. sends `{connected, _}` again when connected, then those events, then
   carries on.

Every event the new owner gets comes from the connection, so the order
holds. If the old owner dies the wait ends; if it does not answer within
5 seconds, the connection closes with `hand_over_timeout`.

The dist client needs none of this: the controller opens stream 0 after
the swap, so nothing of the peer's dist traffic can reach the setup
process first.

## Packet Processing

### Encryption Levels

QUIC uses four encryption levels, each with its own keys:

| Level | Usage |
|-------|-------|
| Initial | ClientHello, ServerHello (derived from DCID) |
| Handshake | EncryptedExtensions through Finished |
| 0-RTT | Early data (optional, from session resumption) |
| 1-RTT | Application data after handshake |

### Packet Types

**Long Header Packets:**
- Initial (type 0x00)
- 0-RTT (type 0x01)
- Handshake (type 0x02)
- Retry (type 0x03)

**Short Header Packets:**
- 1-RTT (application data)

### Frame Processing

Frames are processed in order within a packet. Key frame types:

| Frame Type | Description |
|------------|-------------|
| PADDING (0x00) | Padding for packet size |
| PING (0x01) | Keep-alive |
| ACK (0x02-0x03) | Acknowledgment |
| RESET_STREAM (0x04) | Abort the sending side of a stream |
| STOP_SENDING (0x05) | Ask the peer to stop sending |
| CRYPTO (0x06) | TLS handshake data |
| NEW_TOKEN (0x07) | Token for a later connection |
| STREAM (0x08-0x0f) | Stream data |
| MAX_DATA (0x10) | Connection flow control |
| MAX_STREAM_DATA (0x11) | Stream flow control |
| MAX_STREAMS_BIDI / _UNI (0x12-0x13) | Stream count limits |
| DATA_BLOCKED (0x14) | Blocked by the connection limit |
| STREAM_DATA_BLOCKED (0x15) | Blocked by a stream limit |
| STREAMS_BLOCKED_BIDI / _UNI (0x16-0x17) | Blocked by a stream count limit |
| NEW_CONNECTION_ID (0x18) | Issue new CID |
| RETIRE_CONNECTION_ID (0x19) | Retire old CID |
| PATH_CHALLENGE (0x1a) | Path validation |
| PATH_RESPONSE (0x1b) | Path validation response |
| CONNECTION_CLOSE (0x1c-0x1d) | Close connection |
| HANDSHAKE_DONE (0x1e) | Server signals handshake confirmed |
| IMMEDIATE_ACK (0x1f) | Ask the peer to acknowledge now (draft-ietf-quic-ack-frequency-14) |
| RESET_STREAM_AT (0x24) | Reset with reliable delivery up to an offset |
| DATAGRAM (0x30-0x31) | Unreliable datagram (RFC 9221) |
| ACK_FREQUENCY (0xaf) | Ask the peer to acknowledge less or more often (draft-ietf-quic-ack-frequency-14) |

## TLS Integration

### Handshake Flow (Client)

```
Client                                  Server
  │                                       │
  │───── Initial[ClientHello] ──────────►│
  │                                       │
  │◄──── Initial[ServerHello] ───────────│
  │◄──── Handshake[EncryptedExtensions] ─│
  │◄──── Handshake[Certificate] ─────────│
  │◄──── Handshake[CertificateVerify] ───│
  │◄──── Handshake[Finished] ────────────│
  │                                       │
  │───── Handshake[Finished] ───────────►│
  │                                       │
  │◄════ 1-RTT[Application Data] ════════│
```

### Key Derivation

Keys are derived using HKDF with the following hierarchy:

```
                    PSK (or 0)
                        │
                        ▼
                 ┌─────────────┐
                 │ Early Secret│
                 └──────┬──────┘
                        │
          ┌─────────────┼─────────────┐
          ▼             │             ▼
    client_early    binder_key    res_secret
    traffic_secret                    │
                                      │
                        ▼             │
              ┌───────────────┐       │
    (EC)DHE──►│Handshake Secret│      │
              └───────┬───────┘       │
                      │               │
        ┌─────────────┼─────────────┐ │
        ▼             │             ▼ │
   client_hs      server_hs    derived│
   traffic        traffic         │   │
   secret         secret          │   │
                                  ▼   │
                        ┌─────────────┐
                        │Master Secret│
                        └──────┬──────┘
                               │
              ┌────────────────┼────────────────┐
              ▼                │                ▼
        client_app         server_app      resumption
        traffic            traffic         master
        secret             secret          secret
```

## Stream Management

### Stream IDs

Stream IDs encode initiator and directionality:

| Bits 1-0 | Stream Type |
|----------|-------------|
| 0x00 | Client-initiated, bidirectional |
| 0x01 | Server-initiated, bidirectional |
| 0x02 | Client-initiated, unidirectional |
| 0x03 | Server-initiated, unidirectional |

### Stream States

**Sending side:**
- Ready → Send → Data Sent → Data Recvd (terminal)
- Ready → Reset Sent → Reset Recvd (terminal)

**Receiving side:**
- Recv → Size Known → Data Recvd → Data Read (terminal)
- Recv → Reset Recvd → Reset Read (terminal)

## Flow Control

### Connection-Level

- `MAX_DATA` frame advertises connection-level receive window
- Sender tracks `data_sent` against peer's `max_data`
- Receiver sends `MAX_DATA` updates when buffer space is freed

### Stream-Level

- `MAX_STREAM_DATA` frame advertises per-stream receive window
- Similar tracking at stream granularity
- `DATA_BLOCKED` (0x14) and `STREAM_DATA_BLOCKED` (0x15) frames signal flow control limits

## Congestion Control

The implementation supports pluggable congestion control algorithms:

### Algorithms

| Algorithm | Module | Description |
|-----------|--------|-------------|
| NewReno | `quic_cc` | RFC 9002 default, simple and robust |
| CUBIC | `quic_cc_cubic` | RFC 9438, better high-bandwidth utilization |
| BBR | `quic_cc_bbr` | Bottleneck Bandwidth and RTT-based |

All algorithms support HyStart++ (RFC 9406) for improved slow start exit.

### States

- **Slow Start**: Exponential growth until `ssthresh` (with HyStart++ exit)
- **Congestion Avoidance**: Linear growth (NewReno), cubic function (CUBIC), or pacing-based (BBR)
- **Recovery**: After packet loss detection

### Key Variables

| Variable | Description |
|----------|-------------|
| `cwnd` | Congestion window (bytes) |
| `ssthresh` | Slow start threshold |
| `bytes_in_flight` | Unacknowledged bytes |
| `pacing_rate` | Send rate limit (BBR) |

### NewReno (Default)

**On ACK:**
```
if bytes_acked > 0:
    if cwnd < ssthresh:
        cwnd += bytes_acked  # Slow start
    else:
        cwnd += (bytes_acked * max_datagram_size) / cwnd  # Congestion avoidance
```

**On Loss:**
```
ssthresh = max(cwnd / 2, 2 * max_datagram_size)
cwnd = ssthresh
```

### CUBIC (RFC 9438)

Uses a cubic function for window growth that is more aggressive in high-bandwidth networks:

```
W(t) = C * (t - K)^3 + W_max
```

Where `K = cbrt(W_max * beta / C)` and `C = 0.4`, `beta = 0.7`.

### BBR

`quic_cc_bbr` follows draft-ietf-ccwg-bbr-07 (BBRv3). It probes for
maximum bandwidth and minimum RTT:

1. **Startup**: Doubles sending rate each round trip until bandwidth plateaus or loss is high
2. **Drain**: Reduces inflight to the BDP
3. **ProbeBW**: Cycles DOWN, CRUISE, REFILL and UP, probing for bandwidth every 2 to 3 seconds
4. **ProbeRTT**: When min RTT has not dropped for 10 seconds, halves cwnd for 200 ms to measure it

The `quic_cc` callbacks report bytes, so the delivery rate sampler
matches acknowledged and lost bytes against per-packet snapshots kept in
send order.

When the peer advertised `min_ack_delay`, BBR sets the peer's ACK
frequency per phase (draft-ietf-ccwg-bbr-07 Section 4.1.3.3): at least 4
ACKs per round trip in Startup, Drain, ProbeBW_REFILL, ProbeBW_UP and
ProbeRTT; one ACK per quarter cwnd and half a smoothed RTT in
ProbeBW_DOWN and ProbeBW_CRUISE, halved for each round that exhausts
cwnd; IMMEDIATE_ACK on the last packet of each flight in ProbeRTT. The
offload budget grows by the data a reduced ACK frequency holds back
(Section 5.5.8.2).

### ACK frequency

draft-ietf-quic-ack-frequency-14. Each connection advertises
`min_ack_delay` of 1 ms, the ACK timer's granularity.

- Receiving: a newer ACK_FREQUENCY sets how many ack-eliciting packets
  wait for an ACK (capped at 64), the ACK timer delay, and when a gap
  in packet numbers sends an ACK at once (Section 6.2). IMMEDIATE_ACK
  sends one at once.
- Sending: `quic_cc:ack_frequency/2` gives the controller's request;
  only BBR makes one. The connection sends it when the peer advertised
  `min_ack_delay`, at once for more ACKs and at most once per smoothed
  RTT for fewer, and resends only the latest one when lost. The PTO
  keeps the larger `max_ack_delay` until the peer acknowledges a
  smaller one (Section 7).
- To a peer that advertised `min_ack_delay`, IMMEDIATE_ACK also rides
  on 1-RTT PTO probes (Section 7), on PMTU probes (Section 8.3), and
  goes out alone after a client moves to a new path (Section 8.4).

### Packet Pacing

All algorithms use packet pacing (RFC 9002 Section 7.7) to prevent bursts:
- Packets are spaced based on pacing rate
- Prevents buffer bloat at bottleneck links
- Improves throughput on lossy networks

## Loss Detection

### Packet Loss Detection

Two mechanisms detect packet loss:

1. **Packet Threshold**: A packet is lost if a later packet in the same number space has been acknowledged and the gap exceeds the threshold (default: 3).

2. **Time Threshold**: A packet is lost if it was sent more than `max(smoothed_rtt + max(4 * rtt_var, 1ms), 1.125 * smoothed_rtt)` before the largest acknowledged packet.

### Probe Timeout (PTO)

When no ACKs are received, PTO triggers retransmission:

```
PTO = smoothed_rtt + max(4 * rtt_var, 1ms) + max_ack_delay
```

After PTO expires:
1. Send 1-2 ack-eliciting packets
2. Double PTO for next timeout
3. After persistent congestion, reset to slow start

## Connection Migration

### Path Validation

When the peer's address changes:

1. Send `PATH_CHALLENGE` frame with random 8-byte data
2. Peer responds with `PATH_RESPONSE` containing same data
3. Path is validated upon receiving correct response

### Migration Process

When a client's packets come from another address, the server:

1. Follows the highest-numbered non-probing packet at once, without waiting
   for validation: after a NAT rebinding the old address is dead (RFC 9000
   Section 9.3)
2. Challenges the new address and the old one, and sends the new one at most
   three times what it received from there until it answers (Section 9.3.1)
3. Goes back to the last validated address if the new one does not validate
   (Section 9.3.2)
4. Resets congestion control, RTT and PMTU once the path is validated, unless
   only the port changed (Section 9.4)

Each of these needs a connection ID the client can be sent there (Section 9.5).
`path_cid_for/4` chooses it. An unused one always serves. One the client has on
another path serves only when the packets come in on the same socket and carry the
same ID of ours as on that path (`continued_cid/2`), which is what a NAT leaves
unchanged. For this each `#path_state{}` holds both IDs, `dcid` and `peer_dcid`,
and a batch of packets is read in runs sent to one ID of ours each
(`by_dcid/2`). Without an ID the server does not follow.

When the server goes back to an earlier address, `cid_to_go_back_with/1` takes the
ID that address had, or an unused one if the client retired it. The ID in use
serves only if the client sent to the same ID of ours from both. With none,
`migration_state` is `no_dcid`: nothing is sent until the client gives one. A path
that did not answer in time stays as `failed` with its ID, and
`forget_failed_paths/1` retires that once the client is heard at the address in
use.

A client moving to the preferred address is the exception to step 1: the server
answers from the original one until the new path is validated (Section 9.6.2). A
challenge from the client there is answered as part of that path, under its
connection ID and within its limit. There is no way back, so the server makes sure
first. The client has to answer the challenge there under the ID of ours that told
of its move (`answered_under/3`). It uses each of our IDs at one of our addresses
only (Section 9.5), so a packet that comes to another one moves nothing
(`belongs_elsewhere/3`). `homes` in `#mig{}` holds that address: where the ID was
seen first, at the preferred address only if the client has probed there. A few
newest packets in a row that come to another one change it, or the next probe while
the client has only probed, so a copied packet can mislead the server for as long
as packets are copied, and no longer. Once the
server has moved, a newer packet at
the original address is dropped after it is decrypted (`drop_unwanted/2`), and a
delayed one is read.

After a move during the handshake, the challenge goes out at once only if that
leaves room for the handshake, and again when the handshake is complete, since
the client cannot be sure to read it before. An address the client left before
there were 1-RTT keys is kept, with its limit, and challenged at that point too.
If none of the client's addresses validates, the connection closes with
`path_validation_failed`.

The limit of step 2 also covers the 1-RTT packets a server sends before the
handshake is complete, such as acknowledgements of 0-RTT data. What does not fit
is held (`must_hold/3`), up to 64 datagrams. Past that a datagram is dropped, and
loss recovery repeats what it carried, except for acknowledgements: the next one
covers the same packets.

Where the server differs from RFC 9000 is listed under Connection Migration in
[features.md](features.md).

With `notify_peer_address`, `server_recv_pass/4` in `quic_connection` holds
what a pass from another address delivers until step 1 is decided, so the
owner hears of the address before the data. The tests are
`quic_peer_address_notice_tests` and `quic_h3_peer_address_tests`.

## Key Update

RFC 9001 Section 6 defines key update mechanism:

1. Sender increments key phase bit in packet header
2. Derives new keys from current application secrets
3. Receiver detects phase change and derives matching keys
4. Old keys retained briefly for reordered packets

```
next_app_secret = HKDF-Expand-Label(current_app_secret, "quic ku", "", hash_len)
```

### Key lifecycle

You need this when you touch anything that installs, selects or drops keys.
Each set of keys is dropped as soon as the protocol has no more use for it.

| Keys | Dropped when | Reference |
|---|---|---|
| Initial | The client sends its first Handshake packet; the server receives its first one | RFC 9001 Section 4.9.1 |
| Handshake | The handshake is confirmed | RFC 9001 Section 4.9.2 |
| 0-RTT, client | 1-RTT keys are installed, or 0-RTT is rejected (EncryptedExtensions without `early_data`, or a HelloRetryRequest) | RFC 9001 Sections 4.9.3 and 4.6.2 |
| 0-RTT, server | Three probe timeouts after the first 1-RTT packet arrives, on both receive paths | RFC 9001 Section 4.9.3 |
| Previous generation of a key update | Three probe timeouts after the first packet under the new keys authenticates | RFC 9001 Section 6.5 |

A key update goes through three steps:

1. `initiate_key_update/1` derives the next keys and keeps the current ones
   as `prev_keys`. It runs from `quic_connection:key_update/1` or when the
   AEAD confidentiality limit is reached.
2. The first packet that authenticates under the new keys confirms the
   update and arms the retirement timer (`opened_with/3`).
3. `retire_prev_keys/1` drops the previous keys three probe timeouts later.

While `prev_keys` is held, `key_update/1` returns
`{error, key_update_too_soon}`: the peer may still hold its old read keys and
would drop the packets (Section 6.5). The update forced by the confidentiality
limit does not wait, because that limit is mandatory (Section 6.6).
Where to look: the "Key Update" banner in `src/quic_connection.erl`. Tests:
`quic_key_update_*_tests`, `quic_prev_keys_retire_tests`,
`quic_key_discard_tests`, `quic_client_0rtt_discard_tests`,
`quic_server_0rtt_discard_tests`.

## Connection ID Management

### Local CID Pool

- Generate and issue CIDs via `NEW_CONNECTION_ID` frame
- Track sequence numbers and stateless reset tokens
- Retire old CIDs via `RETIRE_CONNECTION_ID`

### Peer CID Pool

- Store CIDs received from peer
- Select appropriate CID for path
- Respect `active_connection_id_limit` transport parameter

## Session Resumption and 0-RTT

### Session Tickets

After a successful handshake, the server may issue a `NewSessionTicket`:

1. Server sends ticket after handshake completion
2. Client receives via `{session_ticket, Ticket}` message
3. Client stores ticket for future connections
4. Ticket contains PSK identity, resumption secret, and max_early_data

### Resumption Flow

```
Client                                  Server
  │                                       │
  │───── Initial[ClientHello+PSK] ───────►│
  │───── 0-RTT[Early Data] ──────────────►│ (optional)
  │                                       │
  │◄──── Initial[ServerHello+PSK] ────────│
  │◄──── Handshake[EncryptedExtensions] ──│
  │◄──── Handshake[Finished] ─────────────│
  │                                       │
  │───── Handshake[Finished] ────────────►│
  │                                       │
  │◄════ 1-RTT[Application Data] ═════════│
```

### 0-RTT Early Data

When resuming with a stored ticket:

1. Client derives `early_keys` from PSK
2. Client sends 0-RTT packets (type 0x01) immediately
3. Server validates PSK and derives matching keys
4. Server processes early data or rejects it; the client's owner then gets
   `early_data_rejected` with the streams to retry, whose IDs the next
   streams take
5. Client falls back to 1-RTT if early data rejected

A HelloRetryRequest counts as the rejection, at once (RFC 9001 Section
4.6.2). A Retry does not: the client sends the same ClientHello again and its
0-RTT data again, under packet numbers that keep counting (RFC 9000 Section
17.2.5.3). 0-RTT data written after the server accepted it still counts
against the connection's flow-control limit.

**Limitations:**
- 0-RTT data is not forward-secret
- Max early data size is limited by ticket's `max_early_data_size`
- Replay protection is application-layer responsibility

## DATAGRAM Extension (RFC 9221)

### Overview

DATAGRAM frames provide unreliable message delivery:

- Not retransmitted on loss
- No flow control (use connection-level limits)
- Useful for latency-sensitive data (gaming, real-time media)

### Transport Parameter Negotiation

Datagram support is negotiated via the `max_datagram_frame_size` transport parameter:

| Value | Meaning |
|-------|---------|
| 0 or absent | Datagrams not supported (default) |
| 1-65535 | Maximum DATAGRAM frame size accepted, frame type and length included |

Each direction is negotiated on its own: an endpoint sends datagrams only
when its peer advertised a non-zero value. The largest payload that can be
sent is the smaller of the peer's value less the frame type and length, and
what fits in one packet at the confirmed path MTU (RFC 8899 Section 3).

### Configuration

```erlang
%% Enable datagram support (client)
quic:connect(Host, Port, #{
    max_datagram_frame_size => 65535  % Recommended: accept any size
}, Owner).

%% Enable datagram support (server)
quic:start_server(my_server, Port, #{
    max_datagram_frame_size => 65535,
    cert => Cert,
    key => Key
}).
```

### API

```erlang
%% Largest payload send_datagram/2 accepts now
MaxSize = quic:datagram_max_size(ConnRef).
%% Returns 0 if datagrams not supported; grows with the path MTU

%% Send a datagram (unreliable)
ok = quic:send_datagram(ConnRef, Data).
%% Returns {error, datagrams_not_supported} if peer didn't advertise
%% Returns {error, datagram_too_large} if the frame exceeds peer's limit
%% Returns {error, datagram_too_large_for_path} if the packet exceeds the path MTU
%% Returns {error, congestion_limited} if cwnd is full (datagram dropped)

%% Receive datagrams (owner process)
receive
    {quic, ConnRef, {datagram, Data}} -> handle_datagram(Data)
end.
```

### Error Handling

| Error | Cause |
|-------|-------|
| `{error, datagrams_not_supported}` | Peer didn't advertise `max_datagram_frame_size` |
| `{error, datagram_too_large}` | The frame, type and length included, exceeds the peer's advertised limit |
| `{error, datagram_too_large_for_path}` | The packet would exceed the confirmed path MTU; may fit once PMTU discovery raises it |
| `{error, congestion_limited}` | Congestion window full (datagram dropped) |

### Protocol Violations

Per RFC 9221, the following result in `PROTOCOL_VIOLATION` connection close:
- Receiving a DATAGRAM frame when we didn't advertise support
- Receiving a DATAGRAM frame, type and length included, larger than our advertised limit

## Active Migration

### Triggering Migration

The `quic:migrate/1` API triggers active connection migration:

1. Application calls `quic:migrate(ConnRef)`
2. Connection rebinds to new local socket
3. PATH_CHALLENGE sent to peer on new path
4. On PATH_RESPONSE: migration complete
5. Congestion controller reset for new path

### Use Cases

- Network handover (WiFi to cellular)
- NAT rebinding recovery
- Load balancing

## Distribution Extension Hooks

`quic_dist` exposes two optional hooks for embedding custom behaviour
in the distribution layer.

### `auth_callback`

A `{Mod, Fun}` pair (or `fun/3`) invoked on both sides between TLS
completion (the `{quic, Conn, {connected, _}}` event) and the
`dist_util` handshake. It inspects the freshly secured connection and
returns `{ok, _}` to admit it or `{error, Reason}` to refuse it.

On the server side the dist controller owns the connection for its
whole life. The listener installs whatever pid the
`connection_handler` returns as the QUIC connection owner *before* it
hands the connection its first packet, so returning the controller
means no event can be delivered anywhere else. With a callback
configured the controller holds the connection in its `init_state`,
runs the callback when the `{connected, _}` event arrives, and only
then notifies the acceptor, which is what starts the `dist_util`
worker, whose sends and receives are calls back into the controller.
A refusal stops the controller normally and closes the connection.

The callback must not open a stream. Stream ids are assigned in the
order streams are opened, and both sides assume the control stream is
stream 0 with the data streams immediately after it, so a stream
opened during authentication shifts everything that follows.
Connection-level checks are what the hook is for: peer certificate,
ALPN, transport parameters, PSK identity.

A callback that returns `{ok, {authenticated_node, Node}}` binds the
connection to `Node`. On the server the controller keeps it, and the
dist worker's receive hands the controller the name the peer announces
in its first handshake message, read as `dist_util` reads it. Any other
name, or a request for a dynamic name, stops the controller and fails
the receive, so `dist_util` shuts the handshake down before
`mark_pending`. On the client the setup process refuses the connection
when `Node` is not the node it dialed. Other `{ok, Info}` values bind
nothing.

Nothing bounds a callback that has already started. The
`auth_handshake_timeout` guards the wait for the QUIC handshake to
complete, not the callback's own execution.

On the client side the callback runs inline in the setup process,
which owns the connection until the controller starts. The controller
takes ownership in its `init/1`, before `start_link/2` returns, so the
events the setup process buffered can be handed over with no window in
which the connection is still delivering to a process that has stopped
reading.

### `register_with_epmd`

Boolean. When `false` (default), `quic_dist` keeps the historical
behaviour of synthesising its own creation number and skipping
`epmd` entirely. When `true`, `listen/1` calls
`(net_kernel:epmd_module()):register_node/3` so the listening port
appears in the configured registry. Useful for mixed-protocol
clusters and external tooling.
