---
name: release-audit
description: Run the read-only audit that gates an erlang_quic release (version bump, CHANGELOG release section, tag, Hex publish). Eight hard gates on one pinned commit (repository state, current specifications, compliance evidence, resource safety, security properties, dependencies and runtime, required commands, protocol and interoperability suites) ending in PASS or NOT CERTIFIED. Use before every release, after the docs-maintainability review, and when asked whether main can be released.
---

# Release audit

This is the audit you run on the commit you intend to release, after the
docs-maintainability review and before the version bump. It checks that the
code follows the current specifications, that no peer can grow a resource
without bound, that authentication and key handling hold, and that every
suite passed. It changes nothing: it ends in PASS or NOT CERTIFIED, and the
release waits for PASS and the maintainer's go.

## Rules

- **Read-only.** Change no source, test, documentation, lock or
  configuration file. Run `rebar3 fmt --check`, never `rebar3 fmt`, which
  rewrites files.
- **Pin the commit.** Record `git rev-parse HEAD` before anything else and
  report it. Every result belongs to that SHA. If HEAD moves, start again.
- **Keep untracked files.** No `git clean`, `git stash -u`, `git checkout .`
  or `git add -A`. Logs, coverdata and generated certificates in the tree stay
  where they are. Files a suite writes are reported, not committed.
- **A skipped test is not a pass.** Name the exact blocker: the missing
  image, the platform, the error.
- **An unavailable dependency is reported, never skipped silently.** When a
  gate depends on something outside the repository that you cannot reach
  (the QUIC Interop Runner repository returns 404, a peer image no longer
  builds, the datatracker is down), say so. If there is a pinned local copy,
  such as the runner checkout in `_build/interop/runner` at the `RUNNER_REV`
  of `interop/run.sh`, use it and record its revision
  (`git -C _build/interop/runner rev-parse HEAD`). Then mark the gate as
  passed on that evidence, or as not run. Either way the report says which.
- **"Latest patch" means what CI resolves.** The supported OTP releases and
  their patch versions are the ones the `unit-tests` matrix in
  `.github/workflows/ci.yml` installs (through `erlef/setup-beam`), read from
  the CI logs of the audited commit. A local install behind that patch is a
  note in the report, not a failure, when CI ran the latest.
- **Findings follow [AGENTS.md](../../../AGENTS.md#specification-issues-are-bugs-not-security-issues).**
  A spec deviation is a public bug, even when it reads as amplification,
  denial of service or a crash: public issue or pull request, CHANGELOG under
  Fixed. Only the [SECURITY.md](../../../SECURITY.md) classes go private:
  code execution, a peer accepted without the authentication the
  configuration asks for, keys or one connection's data reaching someone
  else, TLS weakened below what the configuration allows.

## Before you start

Read [AGENTS.md](../../../AGENTS.md) in full, then the
[protocol-change-review](../protocol-change-review/SKILL.md) and
[rfc-compliance](../rfc-compliance/SKILL.md) skills. The gates below use
their checks.

## Gate 1: repository state

```bash
git rev-parse HEAD
git status --short
```

Stop if tracked files are modified and you do not know who changed them and
why. At the end, `git diff --stat` and `git diff --check` must both be empty.

## Gate 2: current specifications

Check every spec in the [Specifications](../../../AGENTS.md#specifications)
tables the way "Keeping the specifications current" describes:

```bash
curl -sL https://www.rfc-editor.org/rfc/rfc9000.json   # obsoleted_by, updated_by
curl -sL "https://datatracker.ietf.org/api/v1/doc/document/draft-ietf-ccwg-bbr/?format=json"   # rev
```

- Every RFC: `obsoleted_by`, `updated_by`, and its errata on
  `https://www.rfc-editor.org/errata/rfcNNNN`.
- Every draft: the latest revision on the datatracker, compared with the
  revision in the table. For the sections the code relies on, confirm the
  codepoints, error codes, MUST and MUST NOT rules, and role and state
  restrictions in that revision.
- Read RFC 8999 together with RFC 9368, and RFC 9846 as the current TLS 1.3.
- Report every newer revision or update. Never audit against an old revision
  without saying so. The audit does not edit Pending updates; it lists what
  belongs there.

## Gate 3: compliance evidence

For each area (packets, frames, transport parameters, TLS messages, loss
recovery, congestion control, migration, path validation, HTTP/3, QPACK,
DATAGRAM, capsules, the WebTransport primitives, QUIC-LB, Erlang
distribution), give:

- the governing section;
- the code path that implements it;
- a test that accepts the valid case and one that rejects the invalid case;
- the error, close or reset the spec requires, and the test that asserts it.

A rule without a test that tells the right outcome from a crash is
UNVERIFIED. The gate does not pass while a relevant interop run (gate 8) is
skipped.

## Gate 4: resource safety

Show a numeric or structural bound for everything a peer controls:

- connections and processes;
- mailboxes and event queues;
- stream and connection buffers, the CRYPTO reassembly buffer;
- ACK ranges and loss state;
- paths, connection IDs, tokens, tickets, reset tokens, challenges;
- HTTP/3 frames, bodies and field sections;
- the QPACK table, blocked streams, partial instructions, acknowledgements;
- atoms, ETS keys, timers, cache entries, log entries, NIF allocations.

Follow the node name a distribution peer claims before the cookie check
(`quic_dist:claim_peer_name/3`, then
`quic_dist_controller:handle_claim_node/3`). The gate fails unless a remote
peer cannot create atoms that live forever there, or the feature enforces an
authenticated or trusted-network precondition that keeps arbitrary peers out.

## Gate 5: security properties

Check, with the code path and a test for each:

- certificate chain, key usage and extended key usage, SAN hostname and IP,
  trust anchors, client certificates;
- PSK identity and binder selection, and tickets bound to SNI, ALPN and
  cipher;
- the distribution cookie and the optional authenticated-node binding;
- key update order, limits and retirement;
- AEAD confidentiality and integrity limits (RFC 9001 Section 6.6);
- constant-time comparison of secrets and tokens where it matters;
- redacted secrets in logs and crash reports, and key logging only when
  asked for;
- no `binary_to_term/1` or other unsafe decoding of network input;
- no state, key or data shared across connections;
- the optional crypto NIF: its bounds, and the fallback when it is absent.

## Gate 6: dependencies and runtime

- Check `rebar.lock` against current advisories, and for each advisory say
  whether it applies and why.
- Record the runtime:

```bash
cat "$(erl -noshell -eval 'io:format("~s", [filename:join([code:root_dir(), "releases", erlang:system_info(otp_release), "OTP_VERSION"])]), halt().')"
erl -noshell -eval '[application:load(A) || A <- [crypto, public_key, ssl]],
  io:format("ERTS ~s~n~p~n~p~n", [erlang:system_info(version),
    [{A, V} || {A, _, V} <- application:loaded_applications(), lists:member(A, [crypto, public_key, ssl])],
    crypto:info_lib()]), halt().'
```

- Each OTP major in the CI matrix ran at its latest patch (see the rules).
- OpenSSL is a currently patched release.

## Gate 7: required commands

All must succeed:

```bash
rebar3 fmt --check
rebar3 compile
rebar3 eunit
rebar3 proper
rebar3 lint
rebar3 dialyzer
rebar3 xref
rebar3 ex_doc
```

## Gate 8: protocol and interoperability suites

Run, and report each result:

- every applicable Common Test suite (`make test-local`, the rest by name);
- the Linux-only GSO, GRO and batching suites through `docker/run-ct.sh`,
  for example `docker/run-ct.sh quic_server_batching_SUITE`;
- the Docker peer suites with `make test-docker`;
- the QUIC Interop Runner against erlang-quic and quic-go:
  `make interop-image`, then `interop/run.sh -s erlang-quic,quic-go -c erlang-quic,quic-go -t extended`;
- distribution: the `quic_dist_*_SUITE` suites (authentication, PSK,
  certificate verification, clustering, simultaneous connect), then
  `docker/dist/scripts/run_test.sh` and `docker/dist/scripts/run_failure_test.sh`;
- the tests with the crypto NIF built (`QUIC_BUILD_NIF=1`, after removing
  `_build/default/lib/quic`) and without it;
- the CI checks of the audited commit, for the OTP and platform matrix.

A known failure listed in the last docs-maintainability review (for example
an interop case that fails on the previous release too) is reported as
known, with that evidence, not hidden.

## Decision

Return **PASS** only when:

- no peer-controlled resource is left without a bound;
- no authentication, confidentiality, integrity or TLS policy failure exists;
- no spec deviation is left unexplained;
- the specifications and dependencies were checked as gates 2 and 6 say;
- every gate passed, on direct evidence or on the recorded evidence an
  unavailable dependency allows.

Otherwise return **NOT CERTIFIED** with the findings in priority order. Keep
repository defects apart from deployment and runtime issues, and give each
the file and line and the test evidence.

## Report

```
release audit of <sha> on <date>: PASS | NOT CERTIFIED
gate 1 repository: <status>, diff empty at end
gate 2 specs: <each newer version found, or none>
gate 3 compliance: <areas verified>, UNVERIFIED: <rules>
gate 4 resources: <bounds>, open: <resources>
gate 5 security: <properties checked>, findings: <...>
gate 6 runtime: OTP <x.y.z>, ERTS <v>, crypto <v>, ssl <v>, OpenSSL <v>; advisories: <...>
gate 7 commands: <each, result>
gate 8 suites: <each, result, blocker or recorded evidence>
findings: <priority order, repository or deployment, file:line, test>
```
