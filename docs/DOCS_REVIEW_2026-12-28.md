# Documentation and maintainability review, 2026-12-28

The pre-release items of section 14 are applied with this plan.

Scope: `main` at `5963c736`. This plan gates the release that follows
3.4.0. It updates the review of 2026-12-12 (`DOCS_REVIEW_2026-12-12.md`);
the next review should update this file instead of starting over.

## Update of 2027-01-02, for 3.7.2

Scope: `main` at `3dd4eea5` (#731), which adds an unsupervised fallback
in `quic_happy` when `quic_happy_sup` or `quic_conn_sup` is not running
(for example during early `-proto_dist quic` boot on multi-address
hostnames), adds unlinked `quic_connection:start/4` with owner
monitoring, and monitors the caller in the Happy Eyeballs coordinator so
in-flight attempts clean up on caller exit. It adds no option. The rest
of this page still holds.

**Fixed with this release, docs only:**

1. `docs/MODULE_MAP.md`: updates `quic_connection.erl` to 20,296 lines.
2. `docs/DEVELOPER_GUIDE.md`, `docs/GETTING_STARTED.md`, `Makefile`,
   `src/quic.app.src`: bump version references to `3.7.2`.

**Can wait:**

- `quic_connection` is 20,296 lines (20,281 before). Primary problem
  remains **module organisation**.

**Specifications:** no RFC in the tables is newly obsoleted or updated,
and every draft is at the revision the code follows
(`draft-ietf-happy-happyeyeballs-v3-06` stays under Pending updates).

**Version: 3.7.2** (bug fix for early-boot multi-address connects).

## Update of 2027-01-02, for 3.7.1

Scope: `main` at `a1ff614f` (#728 and #729), which adds ALPN-negotiated
stream-0 handshake framing (`erlang-dist-2` alongside `erlang-dist`),
the `{handshake_framing, framed | legacy_compat | strict}` distribution
option (and `-quic_dist_handshake_framing` boot flag), fail-fast
rejection of unframed `<= 3.6.2` peers in `framed` mode, and OTP
`dist_util` grammar-based delimiting of coalesced and fragmented
unframed messages in `legacy_compat` mode. The rest of this page still
holds.

**Fixed with this release, docs only:**

1. `docs/QUIC_DIST.md`: documents `handshake_framing`, the three modes,
   `-quic_dist_handshake_framing`, grammar-based legacy delimiting, and
   the two-step rolling upgrade from `<= 3.6.2`.
2. `docs/DEVELOPER_GUIDE.md`, `docs/GETTING_STARTED.md`, `Makefile`,
   `src/quic.app.src`: bump version references to `3.7.1`.

**Can wait:**

- `quic_connection` is unchanged at 20,281 lines; `quic_dist_controller`
  is 2,889 lines. Primary problem remains **module organisation**.

**Specifications:** no RFC in the tables is newly obsoleted or updated, and
every draft is at the revision the code follows (`draft-ietf-happy-happyeyeballs-v3-06`
stays under Pending updates).

**Version: 3.7.1** (backwards-compatible rolling-upgrade addition for
3.7.0).

## Update of 2027-01-01, for 3.7.0

Scope: `main` at `b42c9ad3` (#726), which frames Erlang distribution
handshake messages on stream 0 with a 16-bit length prefix, splits
Handshake CRYPTO data to fit an unvalidated address's remaining
amplification budget, and raises the default `active_connection_id_limit`
on preferred-address servers from 2 to 6 while reusing same-IP probed-path
CIDs and evicting idle probed paths. It adds no option. The rest of this
page still holds.

**Fixed with this release, docs only:**

1. `docs/features.md`: documents the default `active_connection_id_limit`
   of 6 when `preferred_ipv4` or `preferred_ipv6` is set.
2. `docs/MODULE_MAP.md`: updates `quic_connection.erl` to 20,281 lines and
   aligns `quic_listener.erl` to 2,227 lines.
3. `AGENTS.md`, `CONTRIBUTING.md`, `.agents/skills/protocol-change-review/SKILL.md`:
   keeps PR descriptions short and conversational without diff or test dumps,
   and updates the specification last-checked date to 2027-01-01.

**Can wait:**

- `quic_connection` is 20,281 lines (20,118 before). The migration state
  machine (`#mig{}`) remains the clearest extraction candidate. Primary
  problem: **module organisation**.
- The long-certificate-chain Known issue from 3.6.2 is resolved by
  Handshake CRYPTO splitting in this release.

**Specifications:** no RFC in the tables is newly obsoleted or updated, and
every draft is at the revision the code follows (`draft-ietf-happy-happyeyeballs-v3-06`
stays under Pending updates).

**Version: 3.7.0** (the maintainer's choice, for the breaking distribution
handshake framing change).

## Update of 2026-12-31, for 3.6.2

Scope: the `fix/address-changes` branch (#725), which follows RFC 9000 when a
client changes address and includes #723. It adds no option. The rest of this
page still holds.

**Fixed with this release, docs only:**

1. `docs/SERVER_GUIDE.md`: the option table had neither `socket_backend` nor
   `reset_secret`, and the CHANGELOG of this release asks you to look at both.
   It now also names the close reason `path_validation_failed`.
2. `docs/DESIGN.md`, "Migration Process": when a move during the handshake is
   challenged, and what happens when no address validates.
3. `docs/features.md`: the gaps listed for 3.6.1 are closed. The page lists
   what is not followed on purpose.
4. `src/quic_connection.erl`: two comments still called the address tokens
   signed. They are encrypted.

**Can wait:**

- `quic_connection` is 19,607 lines and 932 functions (18,951 lines before). The
  code that follows a client's address is about 1,900 lines with one purpose
  and its own state (`#mig{}`). It is the clearest candidate for a module of
  its own. Primary problem: **module organisation**.
- The handshake stalls listed under Known issues: the server could split its
  CRYPTO data into packets that fit the room an address has left.

**Specifications:** no RFC in the tables is newly obsoleted or updated, and
every draft is at the revision the code follows.

**Version: 3.6.2** (the maintainer's choice).

## Update of 2026-12-30, for the release after 3.6.0

Scope: `main` at `36567006` with the `feature/notify-peer-address` branch.
The branch adds one option, `notify_peer_address`, which tells a
connection's owner each time the peer's address changes. The rest of this
page still holds.

**Fixed with this release, docs only:**

1. `docs/DEVELOPER_GUIDE.md`: the migration example waited for
   `path_validated` and `path_validation_failed`, which no version sends, so
   it always ended in `migration_timeout`.
2. `docs/DESIGN.md`, "Migration Process": it said the old path is used until
   the new one is validated. The server moves at once, as RFC 9000 Section
   9.3 asks. It now also says where the address notice is made and tested.
3. `docs/features.md`: two rules were listed as not enforced, the limit on
   bytes sent to an unvalidated address and the accounting of old-path
   packets. Both are, with `quic_unvalidated_address_limit_tests` and
   `quic_old_path_packets_tests`. The page now lists the cases that are not
   covered.
4. `docs/RECV_PATH.md`, `docs/MODULE_MAP.md` and `README.md`: the held
   deliveries, four module sizes, and the new event.

**For the maintainer to decide:**

- **`src/h3/quic_h3.erl` counts 499 lines of code of the 500 the lint
  allows** (490 before). The next option added there fails the lint.
  Question 2 below cannot wait for another HTTP/3 change. Primary problem:
  **module organisation**.

**Can wait:**

- In `quic_connection`, the comment in `handle_path_response/2` calls it a
  limitation that a PATH_RESPONSE is taken on any path. RFC 9000 Section
  8.2.3 asks for it. Primary problem: **documentation**, in the source.
- `quic_interop_client` waits for a `path_validated` event that is never
  sent. Primary problem: **code complexity**.
- `docs/HTTP3.md` is 1,572 lines. The split stays proposed.
- `quic_connection` is 18,951 lines (18,778 before).
- The tshark crash of the interop runner came back twice; a new run of the
  case passed (question 4).

**Found by the release audit** and fixed in the same pull request: see Fixed
in the CHANGELOG. Left for later:

- How a server follows a client that changes address. The gaps are listed in
  `docs/features.md`, "Connection Migration". The work is on the
  `fix/address-changes` branch and gets a pull request of its own.
- A message of a STREAM frame costs the owner a mailbox entry whatever its
  size (#711). Flow-control credit bounds it, at about 6 million messages
  with the default windows.

**Specifications:** no RFC in the tables is newly obsoleted or updated, and
every draft is at the revision the code follows. Errata submitted since
2026-11-01 were read. Two are close to this release, and neither changes the
code: 9283 (RFC 9000 Section 9.3, validation may be skipped only for an
address validated recently) and 9404 (RFC 9846 Section 4.2.2, still only
reported).

**Version: 3.6.1** (the maintainer's choice). There is a new option, and `max_owner_queue` now also
counts for the owner of an HTTP/3 connection.

## Update of 2026-12-30, for the release after 3.5.0

Scope: the `feature/h3-handler-none` branch. Since the plan below its pre-release
items went out with 3.5.0, one process can serve every request of an
HTTP/3 connection, and #716 is in this release, which answers
question 3. The rest of this page still holds.

**To fix before the release, docs only:**

1. `docs/HTTP3.md`, "Messages to Owner": the table of events shows neither
   the `request` event with `EndStream`, nor `stream_reset` and
   `stop_sending`. An owner that reads the bodies itself has to handle all
   three.
2. `docs/MODULE_MAP.md`: two sizes moved (`quic_h3` 1,252 to 1,262 lines,
   `quic_h3_connection` 6,731 to 6,870), and `quic_stream_queue` came out of
   `quic_connection` (18,606 to 18,778 with #716 and the fixes for #670, #702, #705 and
   #713). It also says two test modules
   build the connection's `#state{}` by position. There are three:
   `quic_h3_datagram_error_tests` is missing.
3. `README.md`: the HTTP/3 feature list does not name the new way to serve
   a connection.
4. `AGENTS.md`: "Last checked" to 2026-12-30. No RFC in the tables is newly
   obsoleted or updated, and every draft is at the revision the code
   follows.

**Can wait:**

- `src/h3/quic_h3.erl` counts 490 lines of code of the 500 the lint allows
  (499 before two copies of the option checks were merged). Question
  2 below stays open. Primary problem: **module organisation**.
- `docs/HTTP3.md` is 1,568 lines and gained a section. The split proposed
  before is worth more now: a server guide, a client guide and the
  reference. Primary problem: **navigation**.
- `quic_test_echo_server:cert_and_key/0` writes its certificate under a
  name in `/tmp` that is unique in one VM only. Two test runs at the same
  time can overwrite each other's and fail with
  `signature_not_accepted_by_certificate`. CI runs one VM and is not
  affected. Primary problem: **code complexity**, in a test helper.
- `quic_h3_failures_SUITE:stopping_the_server_sends_what_its_sender_holds`
  fails on macOS with `connect_timeout`, on 3.5.0 as well.

**Version: 3.6.0** (confirmed). There are new options, and nothing changes
without them.

## What it found, in a few lines

The reading path still works, and the new options and events of #703 and
#704 came with their guides. Four gaps stand before the release, all
docs-only:

1. **When a session ticket is offered:** `docs/CLIENT_GUIDE.md` lists the
   conditions, and two new ones are missing.
2. **The `verify_peer` change for distribution** sits under Fixed in the
   CHANGELOG. It is about peer authentication, and it can stop a working
   cluster from connecting after the upgrade.
3. **`docs/MODULE_MAP.md`:** sizes, counts and one wrong statement.
4. **`AGENTS.md`:** the "Last checked" date.

The version is settled: 3.5.0 (question 1).

## 1 to 3 and 6. Structure, starting point, concepts

Unchanged. A new developer starts at `docs/GETTING_STARTED.md`, a
contributor at `docs/MODULE_MAP.md`, then `docs/DESIGN.md`. No new concept
needs a page of its own.

## 4 and 5. Per-document verdicts

Only the documents that need work are listed. No document is missing.

| Document | Verdict | Reason |
|---|---|---|
| `docs/CLIENT_GUIDE.md` | **update, pre-release** | "The ticket is offered only when..." names the server name, ALPN and cipher. Add: the connection verifies the server the same way as the one that got the ticket, and the server's certificate has not ended, with seven days at most. |
| `docs/QUIC_DIST.md`, `docs/features.md`, `README.md` | **update, pre-release** | They promise 0-RTT reconnection between nodes, which does not exist (section 8). In a pull request of its own. |
| `CHANGELOG.md` | **update, pre-release** | Move the `verify_peer` entry from Fixed to Security, and say first who has to act: each node's certificate must name the host in its node name before the upgrade. |
| `docs/MODULE_MAP.md` | **update, pre-release** | See section 7. |
| `AGENTS.md` | **update, pre-release** | "Last checked" to 2026-12-28. No other change (section 6b). |
| `docs/HTTP3.md` | small fix, can wait | The client's `verify` row shows no default. |
| `docs/HTTP3.md`, `docs/QUIC_DIST.md` | split, section map | As before. |

## 6b. Specification list (checked 2026-12-28)

No RFC in the tables is obsoleted, and the `updated_by` entries are the
known ones. Every draft is at the revision the code follows. Happy
Eyeballs v3 is still at -06, as Pending updates says. Errata were not read;
the release audit does that.

## 7. Navigation: what `docs/MODULE_MAP.md` must say

Measured with `xref` on `5963c736`:

| Module | Lines, map | Lines, now | Called by, map | Called by, now | Calls, map | Calls, now |
|---|---:|---:|---:|---:|---:|---:|
| `quic_cert` | 495 | 596 | 6 | 9 | 0 | 0 |
| `quic_connection` | 18,307 | 18,606 | 7 | 7 | 28 | 29 |
| `quic` | 1,208 | 1,274 | 7 | 7 | 7 | 7 |
| `quic_listener` | 1,872 | 2,156 | 6 | 6 | 12 | 14 |
| `quic_h3` | 1,243 | 1,252 | 4 | 4 | 3 | 3 |
| `quic_h3_connection` | 6,301 | 6,731 | | | | |

- 70 modules and about 60,000 lines, not 69 and 58,000.
- `quic_log` is listed among the modules with no caller. Four modules call
  it now, so the list has fifteen entries.

## 8 to 10. Module size and complexity findings

- **`src/h3/quic_h3.erl` counts 499 lines of code, against a lint limit of
  500** (491 at the last review). The next function added there fails the
  lint. Primary problem: **module organisation**. Question 2.
- **`src/quic_listener.erl`: 2,156 lines, 111 functions (+284 lines).** It
  gained the datagram filter, the per-Initial Retry decision, the stateless
  reset limit and the process limit. Its header still lists four duties.
  Primary problem: **documentation**. The header section proposed last time
  ("what the listener decides", one line per rule) is now worth more. A
  later split could take out address validation, which already has its own
  record and `test/quic_listener_unvalidated_tests.erl`.
- **`src/quic_connection.erl`: 18,606 lines, 892 functions, 101 fields in
  `#state{}` and 53 in `#conn_cfg{}`.** Unchanged finding.
- **`src/h3/quic_h3_connection.erl`: 6,731 lines, 396 functions, 73
  fields.** `quic_h3_buffer` came out of it, which is the right direction.
- **One order-dependent test.**
  `resuming_keeps_the_end_of_the_server_authentication_test_` in
  `quic_resumption_tests` fails when the tests before it leave more than
  1,000 messages in the shared EUnit process: a client does not send a
  ticket to an owner that far behind. The full `rebar3 eunit` passes. The
  test should set `max_owner_queue => infinity`.
- **Distribution does not resume sessions, though the docs say it does.**
  Nothing stores a ticket in `quic_dist_tickets` or reads one when dialing:
  the table is empty on both nodes after a connect and a reconnect. The
  module also misreads a ticket's lifetime, which has no effect while it is
  unused. Primary problem: **documentation**. Question 5.

## 11 and 12. Contributor workflows, diagrams

Adequate. Nothing new.

## 13. Questions for the maintainer

1. **Version: 3.5.0** (confirmed). There is a new public function
   (`quic:notify_stream_acked/2`), a new option (`datagram_filter`) and a
   new form of `address_validation`, so it is not a patch. Some setups must
   change before they upgrade: distribution with `verify_peer`, and servers
   with a misspelled `verify`, with `fail_if_no_peer_cert`, or that relied
   on PSKs next to `require_client_cert`. 3.4.0 already carried breaking
   entries, so 3.5.0 fits.
2. **`quic_h3.erl` at 499 of 500.** Split it, or add it to the ignore list?
   It can wait for this release, not for the next HTTP/3 change.
3. **Is #716 in this release?**
4. Still open: renaming `docs/DEVELOPER_GUIDE.md`, the tshark note in
   `interop/README.md`, and `scripts/run_docker_dist_bench.sh`. The tshark
   crash came back twice in this round's interop runs.
5. **Session resumption for distribution: build it, or drop
   `quic_dist_tickets`?** For this release, correct the docs and the lifetime
   in a pull request of their own.

## 14. Implementation order

1. **Pre-release, one pull request:** the four
   gaps above, the test fix and this plan.
2. **The release audit** on the resulting commit.
3. **The release:** version bump, CHANGELOG section, tag, GitHub release.
4. **After the release:** the `quic_listener` header, `quic_h3.erl`, the
   `verify` default in `docs/HTTP3.md`, question 4.
