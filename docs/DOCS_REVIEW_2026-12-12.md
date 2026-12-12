# Documentation and maintainability review, 2026-12-12

The five pre-release items of section 14 are applied on branch `fix/audit-2026-12-12`.

Scope: `main` at `01bf672` (PR #654 merged). This plan gates the release
that follows 3.3.2. It updates the review of 2026-11-23
(`DOCS_REVIEW_2026-11-23.md`); the next review should update this file
instead of starting over.

## What it found, in a few lines

The reading path still works, and each change since 3.3.2 came with its
CHANGELOG entry. Five documentation gaps stand before the release, all
small and docs-only:

1. **Address validation:** `docs/SERVER_GUIDE.md` names `address_validation`
   in the new `max_unvalidated_connections` row but never defines it. #631
   also changed what `never` means.
2. **Two stale sentences in `docs/features.md`:** address validation is
   still "opt in", and `hibernate_after => infinity` still "opts out".
3. **`min_recovery_duration`:** the CHANGELOG now advertises its `0`
   setting, but no guide lists the option.
4. **The two usual dates and sizes:** `AGENTS.md` "Last checked" and the
   Happy Eyeballs row, and `docs/MODULE_MAP.md`.
5. **One line in `docs/CLIENT_GUIDE.md`:** `{stop_sending, ...}` now arrives
   once per stream.

One question for you blocks the release: the version (question 1).

## Since the last review

Done:

- **All pre-release items of the last review** (#617).
- **`scripts/run_dist_bench.sh`** runs again. #650 made distribution load
  the quic application before reading its settings, so the bench works,
  and so does the plain `erl -config` boot that `docs/QUIC_DIST.md` shows.

Merged since 3.3.2:

| PR | What | Docs it came with |
|---|---|---|
| #649 | 20 PRs by Johan Bevemyr (#619 to #642), plus three follow-up commits | `SERVER_GUIDE.md` (`max_unvalidated_connections`), `HTTP3.md` (handler stop), `features.md` (`server_name/1`), the three guides (`max_owner_queue` now covers stream credit) |
| #650 | quic_dist loads quic before reading its settings | CHANGELOG |
| #651, #652 | Three test modules bind port 0 instead of a fixed port | none needed |
| #653 | A switch to `manual` counts delivered bytes as consumed (#648) | `quic.erl` doc, `CLIENT_GUIDE.md` |
| #654 | A port-0 listener pool shares one port, and a restart keeps it (#625) | `SERVER_GUIDE.md` (`pool_size` row) |

Still open from the last review: its section 14 item 3, except the dist
bench, and questions 2, 4 and 5.

## 3 to 5. Per-document verdicts

Only the documents that need work are listed.

| Document | Verdict | Reason |
|---|---|---|
| `AGENTS.md` (287) | **update, pre-release** | Set "Last checked" to 2026-12-12. In Pending updates, Happy Eyeballs v3 is now at -06 (section 6b). |
| `docs/MODULE_MAP.md` (102) | **update, pre-release** | Sizes: `quic` 1,196 → 1,208, `quic_listener` 1,729 → 1,872, `quic_connection` 18,063 → 18,226, the tree about 57,000 → 58,000 lines. In the dependency table `quic_listener` is now called by 6, not 5. The new caller is `quic_listener_sup_sup`, which starts listeners through its own `start_listener/2` (#654). Then the measurement date. |
| `docs/SERVER_GUIDE.md` (655) | **update, pre-release** | Add rows for `address_validation` (`never` or `always`, default `never`) and `address_token_max_age_ms` to Server Pool Options, next to `max_unvalidated_connections`. The `address_validation` row must say what #631 changed: with `never`, a busy server (past `max_unvalidated_connections`, or at `max_connections`) still sends a Retry to a client without a token. Today the guide mentions the option without defining it, and `features.md` is the only place that does. |
| `docs/features.md` | **update, pre-release** | Line 19: address validation is no longer only opt-in; say what a busy server does. Line 391: with `hibernate_after => infinity` a connection still runs one fullsweep five seconds after the handshake (#623). |
| `docs/CLIENT_GUIDE.md` | **update, pre-release** | Add `min_recovery_duration` (ms, default 100, `0` ends recovery as RFC 9002 Section 7.3.2 does) to the options table. It exists in the code and the CHANGELOG, but in no guide. In the message table, `{stop_sending, ...}` is reported once per stream (#639). |
| `docs/HTTP3.md` (1,460) | split | As before. |
| `docs/QUIC_DIST.md` (789) | keep, add a section map | As before. |

## 6b. Specification list (AGENTS.md, checked 2026-12-12)

Every RFC in the tables was read through `rfc-editor.org/rfc/rfcNNNN.json`
and every draft through the datatracker:

- **RFCs:** none is obsoleted. The `updated_by` entries are the ones
  already known (RFC 8999 by 9368; RFC 6066 by 8446, 8449, 9325, 9846;
  RFC 7301 by 8447).
- **Drafts:** each is at the revision the code follows: ACK frequency
  -14, reliable stream reset -11, QUIC-LB -22, BBR -07, WebTransport -17.
- **Pending update:** Happy Eyeballs v3 moved from -05 to -06. It is still
  not diffed, so this only updates the row.

## 7. Navigation

Measured again with `xref` on `01bf672`. The top of the dependency table
is the same apart from `quic_listener`, now called by 6 (section 3).
`quic_connection` is still called by 7 and calls 28.

## 8 to 10. Module size and complexity findings (measured)

- **`src/quic_connection.erl`: 18,226 lines (+163).** Most of #649 landed
  here:
  - PATH_CHALLENGE answers;
  - the anti-amplification limit per address;
  - the CRYPTO byte count;
  - stream credit gated on the owner;
  - the STOP_SENDING flag;
  - the settle GC;
  - datagram packing.

  Unchanged finding.
- **`src/quic_listener.erl`: 1,872 lines (+143), the largest growth
  relative to its size.** It now holds six responsibilities:
  1. routing;
  2. connection creation;
  3. address validation and Retry, including the busy rule and the
     unvalidated count (#631);
  4. mailbox bounds per connection (#632);
  5. shedding in the socket-backend receiver (#630);
  6. reporting its port to the pool (#654).

  None is wrong, but the module header still describes routing and
  ownership only. Primary problem: **documentation**. After the release,
  a short "what the listener decides" section in the header, one line per
  rule with the RFC section or option that drives it, would let a reader
  find the busy and overload rules without reading the module. A split is
  not called for yet.
- **`src/quic_listener_sup_sup.erl`: 57 → 87 lines.** It is no longer a
  pure supervisor: `start_listener/2` keeps the pool's port in the
  supervisor's process dictionary. The function comment says why. Fine as
  it is.
- **`src/h3/quic_h3.erl`:** unchanged, still 491 lines of code of 500.
  Question 2.
- **`close_reason/2` exists twice.** Unchanged. Not for this release.
- **Known interop result, not a regression:** the `connectionmigration`
  case with a quic-go client and an erlang-quic server fails on main and
  on 3.3.2 alike. The quic-go client never migrates to the preferred
  address. `rebind-addr` with erlang-quic on both sides crashes the
  runner's tshark under amd64 emulation on an arm64 Mac, after the
  transfer has finished.

## 11. Contributor workflows

Adequate. One addition for `CONTRIBUTING.md`, after the release: Docker
commands on this maintainer's machine need `DOCKER_CONFIG` unset, because
the shell points it at a Colima directory. That is a local setup issue,
so it belongs in a note only if other contributors hit it too.

## 12. Diagrams

None needed.

## 13. Questions for the maintainer

1. **Version.** The Unreleased section has:
   - two entries marked "Breaking":
     - #631: `address_validation => never` sends a Retry when the server
       is busy, and `max_connections` counts validated connections only;
     - #640: an HTTP/3 request handler that no process registered for is
       stopped when its request is cancelled.
   - one behaviour change, not marked: #639, MAX_STREAMS waits for a slow
     owner;
   - a new public function, `quic:server_name/1`, and a new listener
     option, `max_unvalidated_connections`.

   Until now only a major release (3.0.0) carried "Breaking" entries. Is
   it **4.0.0**, or **3.4.0** with the breaking entries called out?
2. **`quic_h3.erl` at 491 of 500 lines of code.** Split it, or add it to
   the ignore list? (Open since three reviews.)
3. **Rename `docs/DEVELOPER_GUIDE.md` to `USER_GUIDE.md`?** (Open since
   five reviews.)
4. **The tshark note in `interop/README.md`?** It now matters on arm64
   Macs, where the runner's tshark can crash after a test (section 8).
   (Open since five reviews.)
5. **`scripts/run_docker_dist_bench.sh` prints an empty table.** Fix it,
   or drop it? `scripts/run_dist_bench.sh` works again since #650.

## 14. Implementation order

1. **Pre-release, one docs-only PR on this branch:**
   - the `AGENTS.md` date and Happy Eyeballs row;
   - the `docs/MODULE_MAP.md` sizes, caller count and date;
   - the `address_validation` and `address_token_max_age_ms` rows in
     `docs/SERVER_GUIDE.md`;
   - the two `docs/features.md` sentences;
   - `min_recovery_duration` and the STOP_SENDING line in
     `docs/CLIENT_GUIDE.md`;
   - this plan.
2. **The release:**
   - your answer to question 1;
   - the full test run on `main` (eunit, proper, every CT suite, the
     socket-backend suites in Docker, the interop matrix, the docker/dist
     cluster and failure tests, the dist bench);
   - the version bump and the CHANGELOG release section.
3. **After the release:**
   - the `quic_listener` header section (section 8);
   - item 3 of the last review, except the dist bench;
   - questions 2 to 5.

## Release gate status

This plan has been given to you. The release waits for your answer to
question 1, and for your choice of which pre-release items in section 14
item 1 to land first. All of them are recommended.
