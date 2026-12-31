# Module Map

Where the code lives and what to read first. The source is 71 modules and about 60,000 lines, and roughly a third of it is one module, so reading in file order does not work. Read this when you are new to the tree, or when you know what you want to change but not where it lives. [docs/DESIGN.md](DESIGN.md) covers how the protocol works; this page covers where it is.

## Read these seven first

In this order, they give you the whole path of a connection without opening the big module:

1. `src/quic.erl` (1,280 lines) is the public API and the owner-message protocol. Its module header lists every message an owner receives.
2. `src/quic_listener.erl` (2,227) accepts connections. Its header is the clearest writing in the tree on connection ownership and the handover race.
3. `src/quic_packet.erl` (418) and `src/quic_frame.erl` (549) are the wire format, with the header diagrams in the packet module.
4. `src/quic_varint.erl` (112) is the encoding everything else is built from.
5. `src/quic_crypto.erl` (671) is the key schedule, and `src/quic_aead.erl` packet protection.
6. `src/quic_cc.erl` (459) is the congestion control behaviour, with `quic_loss` and `quic_ack` beside it.
7. `src/quic_connection.erl` (19,958) is the state machine everything above meets in. Read it by section banner, not top to bottom.

## Layers

| Layer | Modules |
|-------|---------|
| Public API | `quic`, `quic_listener` |
| Connection | `quic_connection`, `quic_connection_state.hrl`, `quic_cid` (both connection ID pools and the two active_connection_id_limits), `quic_stream_queue` (new stream data waiting to be sent, and which stream sends next), `quic_pqueue` (lost data to send again, by urgency), `quic_reassembly` (out-of-order buffers), `quic_interval` (disjoint interval lists, used for reclaimed stream ids) |
| Protocol | `quic_packet`, `quic_frame`, `quic_varint` |
| Crypto | `quic_crypto`, `quic_tls`, `quic_tls_negotiation` (cipher, ALPN and group choices), `quic_keys`, `quic_aead`, `quic_aead_ctx`, `quic_hkdf`, `quic_crypto_nif`, `quic_cert`, `quic_keylog` |
| Recovery | `quic_cc` with `quic_cc_newreno`, `quic_cc_cubic`, `quic_cc_bbr`; `quic_loss` (per-packet-number-space sent packets and loss state, with the probe backoff and bytes in flight connection-wide), `quic_rtt` (the path's RTT estimate, which every space shares), `quic_ack` (the connection's ACK range and frame path, plus an `#ack_state{}` accumulator only tests drive) |
| Transport services | `quic_socket`, `quic_pmtu`, `quic_lb`, `quic_happy`, `quic_ticket`, `quic_token_cache`, `quic_address_token`, `quic_qlog` |
| Logging | `quic_log` (the logger `report_cb`), `quic_redact` (keeps secrets out of status and crash reports) |
| Supervision | `quic_app`, `quic_sup`, `quic_server_sup`, `quic_server_registry`, `quic_conn_sup`, `quic_happy_sup`, `quic_listener_sup`, `quic_listener_sup_sup`, `quic_listener_manager` |
| HTTP/3 | `src/h3/`: `quic_h3`, `quic_h3_connection`, `quic_h3_frame`, `quic_h3_buffer` (a stream's bytes kept until more arrive), `quic_h3_capsule`, plus the client and server escripts |
| QPACK | `src/qpack/`: `quic_qpack`, `quic_qpack_huffman`, `quic_qpack_prefix` |
| Distribution | `src/dist/`: `quic_dist`, `quic_dist_controller`, `quic_dist_dispatch`, `quic_dist_auth`, `quic_dist_tickets`, `quic_epmd`, `quic_discovery*` |
| Interop | `src/interop/`: the runner client and server escripts |

## What depends on what

Most called, so most expensive to change:

| Module | Lines | Called by | Calls |
|--------|------:|----------:|------:|
| `quic_redact` | 271 | 12 | 0 |
| `quic_cert` | 596 | 9 | 0 |
| `quic_varint` | 112 | 8 | 0 |
| `quic_connection` | 19,958 | 7 | 30 |
| `quic` | 1,280 | 7 | 7 |
| `quic_crypto` | 671 | 7 | 1 |
| `quic_listener` | 2,194 | 6 | 14 |
| `quic_h3` | 1,279 | 4 | 3 |

`quic_connection` calling 30 other modules and being called by 7 is the shape to keep in mind: it is the hub, and almost any protocol change lands in it.

The counts come from the `xref` module call graph of `_build/default/lib/quic/ebin`, counting only modules of this application, measured on 2026-12-30. Measure again rather than copy them.

## Modules no grep will lead you to

Fifteen modules have no caller anywhere in `src`. None is dead, and each is reached a different way:

| Module | How it is reached |
|--------|-------------------|
| `quic_cc_cubic` | `quic_cc` maps the `cc_algorithm` option to it internally and calls it through the `quic_cc` behaviour. `quic_cc_newreno` and `quic_cc_bbr` are not here: `quic_cc` also calls them by name, NewReno on a fast path and BBR for its ACK frequency requests |
| `quic_epmd` | Named in a VM argument, `-epmd_module quic_epmd` |
| `quic_h3_client`, `quic_h3_server`, `quic_interop_client`, `quic_interop_server` | escript entry points, built per rebar3 profile |
| `quic_app`, `quic_dist_sup`, `quic_dist_tickets`, `quic_listener_sup_sup` | Started by a supervisor as a child spec, by name |
| `quic_discovery_static`, `quic_discovery_dns` | Selected by dist configuration |
| `quic_flow`, `quic_stream` | Standalone helpers. The connection implements its own flow control and stream state inline |
| `quic_h3_capsule` | A primitive for extension libraries, used by `erlang_masque` |

## Reading quic_connection

The file carries section banners, and the module header lists them in order.
The ones worth knowing:

- API and gen_statem callbacks, then the five state functions: `idle`, `handshaking`, `connected`, `draining`, `closed`.
- TLS handshake, then PSK validation and the session ticket store, then the handshake's server flight. Its second half, the TLS message driver, sits inside the packet-processing region because that is where CRYPTO frames arrive.
- Packet send layer: frames and payloads become packets, at all three levels.
- Packet processing, the largest region, covering decrypt, parse and the batched receive path.
- Stream processing and reassembly; socket I/O; ACK emission and decimation; delivery to the owner.
- Send path, then the send queue; the order data leaves in is in `quic_stream_queue`.
- Timers: retransmission, PTO, idle, keep-alive, pacing.
- Key update, migration, PMTU.

The two hot paths have their own walkthroughs: [SEND_PATH.md](SEND_PATH.md) and
[RECV_PATH.md](RECV_PATH.md).

## Reading quic_h3_connection

`src/h3/quic_h3_connection.erl` (6,929 lines) is the second largest module and
holds all of HTTP/3 for one connection, client and server. It also carries
section banners:

- API, then the gen_statem states: `bootstrapping`, `early_data`, `awaiting_quic`, `h3_connecting`, `connected`, and the two GOAWAY states.
- `take_over/2`, near the top, is the one API function that does not run in the HTTP/3 process. `quic_h3:connect/3` and the server hand-off call it in their own process. It reads that process's mailbox for what the connection sent before the swap, and the connection resends it to the HTTP/3 process before anything newer (`hand_over` in `quic_connection`; see [Connection ownership](DESIGN.md#connection-ownership)).
- Critical streams (control, QPACK encoder and decoder), then stream handling: request and response frames, field sections, blocked streams.
- Push stream handling on the receiving side, then, further down, server push and client push on the sending and bookkeeping side.
- Sending: requests, responses, trailers, DATA.
- Per-stream handler registration and the bytes held for a handler.

Its `#state{}` is defined in the module. Three test modules build it by position (`make_test_state/1` in `quic_h3_push_tests`, `quic_h3_compliance_tests` and `quic_h3_datagram_error_tests`), so a new field must be added to all three.

`#state{}` of `quic_connection` lives in `src/quic_connection_state.hrl` and has 107 fields, plus 53 in `#conn_cfg{}`, the settings fixed at start. When you change one, grep for the field name rather than reading the function you are in: most fields are touched in several regions.

## Where tests live

`test/` is flat: `quic_*_tests.erl` for EUnit, `prop_quic_*.erl` for properties, `quic_*_SUITE.erl` for Common Test. A subsystem's tests are named after it, so `quic_loss_time_threshold_tests.erl` is the place to learn loss detection by example.
