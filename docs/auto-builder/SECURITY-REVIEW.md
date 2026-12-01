# Security review

**Current status (production phase P1, after two independent re-reviews on 2026-11-20 and the fixes that followed each):** no Critical or High finding is open in the reviewed scope. The r2 changes were independently reviewed in r3; the DEC-63..65 changes have not been independently re-reviewed. The register below shows the current state of each design-phase item (the original open/closed history is in DECISIONS.md and the milestone sections). Methods across the project: static inspection, the project's own tests, reviewers' local probe scripts. Penetration testing: not performed. Dependency scanning: not performed (no runtime dependencies). **No claim of security is made.**

Open items (all Medium or lower): the residual risks listed at the end of the P1 re-review section below, and three earlier Low items that are accepted with reasons (DEC-57): M2-05, M3-11, M4-02. M2-22b was fixed in round r1 (DEC-56); M3-12 and M3-13 were already fixed and are closed. The first r1 pass was performed by the author; the independent follow-up is recorded below (DEC-58). Fixed or mitigated in the production phase: S-02 (mitigated by the host-only agent facet; the raw `guard.call` still trusts its caller by design), S-03, S-04, S-05 (mitigated), S-06, S-07, S-08 (mitigated), S-09, M2-21, M2-22a, M5-05 and the explain wording for uninterpretable values (DEC-43 to DEC-54).

## Register (source: security-engineer report 2026-10-30; resolution in DECISIONS.md)

| ID | Title | Sev | Milestone gate | Resolution reference | State |
|---|---|---|---|---|---|
| P-01 | Canonicalisation differential / TOCTOU (paths, URLs, getters/Proxy, dup keys) | High (Pot.) | M1, M3 | DEC-07 plain-JSON snapshot, sink-level differential tests | Closed (re-read in code by the M6 security review) |
| P-02 | Provenance spoofing/omission | High (Pot.) | M2 | DEC-04 default-untrusted, session taint, asserted label | Closed (re-read in code by the M6 security review) |
| P-03 | Fail-open on audit/store/engine failure | High (Pot.) | M2 | DEC-03 no fail-open on engine error, unknown tool deny | Closed (re-read in code by the M6 security review) |
| P-04 | SSRF via allowed URL tools | High (Pot.) | M5 | DEC-07 guarded fetch, dot-boundary suffix | Closed for the sample app (loopback fixture); PRYSM matchers re-verified M6 |
| P-05 | Viewer rebinding/token leakage/XSS | High (Pot.) | M6 | DEC-10 static report first; hardened live viewer last | N/A (no live viewer built; static report only) |
| P-06 | Policy parsing/injection (YAML, proto pollution, dup keys) | High (Pot.) | M1 | DEC-02 strict JSON, JCS hash | Closed (re-read in code by the M6 security review) |
| P-07 | Audit chain weakness (truncation, preimage, retention, concurrency) | High→Medium if documented (Pot.) | M2 | DEC-03 | Mitigated as documented (tamper-evident only; needs external anchor) |
| P-08 | Secrets/PII in audit, errors, denial oracle | High (Pot.) | M2 | DEC-03/DEC-05 single redaction choke point, HMAC digests | Closed (re-read in code by the M6 security review) |
| P-09 | Tool-result injection / result laundering | High (Pot.) | M3 | DEC-04 session taint scenario test | Closed (re-read in code by the M6 security review) |
| P-10 | Audit log injection (newlines/ANSI/oversize) | Medium | M2/M4 | JSON-encode, escape, size caps | Closed (re-read in code by the M6 security review) |
| P-11 | Unicode confusables / bidi | Medium (High if IDN allowed) | M1 | DEC-02/DEC-07 | Closed (re-read in code by the M6 security review) |
| P-12 | Symlink/junction/path tricks | Medium (High for write tools) | M1/M5 | DEC-07 realpath | Closed (re-read in code by the M6 security review) |
| P-13 | ReDoS / eval DoS (sync, no wall-clock timeout) | Medium | M1 | linear matcher, size limits, `limit_exceeded` | Closed (re-read in code by the M6 security review) |
| P-14 | Precedence bugs, `monitor_only` kill switch | Medium | M1 | DEC-02/DEC-03 | Closed (re-read in code by the M6 security review) |
| P-15 | Policy tamper/rollback | Medium | M1/M2 | read-once, optional pin, no hot reload | Closed (re-read in code by the M6 security review) |
| P-16 | Identity spoofing / ctx race | Medium | M2 | immutable per-call ctx, concurrency test | Closed (re-read in code by the M6 security review) |
| P-17 | Supply chain, `node:sqlite` stability | Medium | M0 | lockfile, `npm ci`, ignore-scripts, import-graph test | Closed for M5 scope (no runtime deps; no npm audit run) |
| P-18 | Adapter secrets / spend abuse | Medium | M5 | redaction, per-session cap | N/A (no real model adapter; mock only) |
| P-19 | Decision-id/result replay | Low | M2 | bind result to decision digest | Closed (re-read in code by the M6 security review) |
| P-20 | Timestamp trust | Low | docs | documented | Documented limit |
| P-21 | Retention vs evidence | Low | M2 | DEC-03 checkpoint | Mitigated (checkpoint/prune with strict expectPruned) |

## Claims downgraded from draft v1
T2 (guarded handles) is a convention in-process, a control only in proxy deployment; T4 freeze is not sufficient (plain-JSON snapshot required); T9/T10 not verified controls yet; "tamper-evident" requires anchoring and does not cover a same-user attacker who rewrites everything; provenance is an assertion; "fail-closed" headline contradicted by D6 in v1 (fixed by DEC-03); acceptance IDs were cited before REQUIREMENTS.md was populated (now populated; security-engineer read it while empty).

## Required security regression tests (from register; to be placed in TESTING.md)
Table-driven sink differential per matcher (paths, URLs, unicode), getter/Proxy/mutation rejection, store-throws fail-mode matrix, concurrent writers linear chain, row mutate/delete/reorder/tail-truncate detection, canary across args/results/errors/stack/CLI/export/report, YAML-free policy abuse set (alias n/a, `__proto__`, duplicate keys), pathological glob timing, tainted-session exfiltration scenario, ctx interleaving, viewer header/Host/Origin/token tests (M6), `innerHTML` grep.

## Not done
Dynamic testing, dependency scanning, Windows junction behaviour tests, legal/privacy review of audit retention.

## M1 review findings (security-engineer, 2026-10-30; static inspection + own local probe scripts; no pen testing)
| ID | Finding | Sev | State |
|---|---|---|---|
| F-01 | Deny rule bypass via mixed `string[]` (spec hole; any-vs-all quantification) | **High, Confirmed** | Fix specified (SPEC §10.1); Open until re-verified |
| F-02 | Snapshot walk lacks work bound for shared-reference graphs (13.6 s measured; deeper = OOM) — decide() not total | Medium, Confirmed | Fix specified (§10.2); Open |
| F-03 | Decision not bound to the snapshot the tool receives (TOCTOU at integration boundary) | Medium, Confirmed (API) | Fix specified (§10.5); closes in M2 guard design; Open |
| F-04 | Case-insensitive path match uses toLowerCase not folding (ſ, ı) | Medium, Potential | Fix: ASCII-only paths (§10.3); Open |
| F-05 | 1000 rules x 8 KiB arg glob = 7.9 s decide() | Medium/Low, Confirmed | Fix: precompile, star cap, work budget (§10.2); Open |
| F-06 | Windows aliases COM¹, CONIN$, fullwidth dots not rejected | Low, Potential | Fix: ASCII-only + reserved names (§10.3); Open |
| F-07 | Hidden characters allowed in policy values (U+00AD, U+061C, …) | Low, Confirmed | Fix (§10.7); Open |
| F-08 | Fixture cc deny is a blocklist | Low, Confirmed (fixture) | Fix: deny-if-present (§10.9); Open |
| F-09 | NFC compared but raw string given to the tool | Low, Potential | Fix: NFC snapshot (§10.4); Open |
Register state after M1 review: P-04 (domain part), P-06, P-14, P-15 Closed for M1; P-01, P-11, P-12, P-13 Open pending fixes above. No finding accepted by the owner.

### M1 re-verification (security-engineer pass 2; static + own scripts; no pen testing; 2026-10-30)
Closed with evidence: F-01, F-02, F-03 (M1 API; M2 guard must pass `evaluate().snapshot`), F-04, F-06, F-08, F-09. F-05 closed for glob only; F-07 partial.
New: N-01 Medium Confirmed (deny rule unmatched by unparseable value → broader permit of another predicate kind wins), N-02 Medium/Low Confirmed (path/domain predicates unmetered; 1000 rules x 256x250-char string = 2.6 s), N-03 Low (toolInfo returns live mutable object), N-04 Low (invisible char classes). All have fixes specified in POLICY-SPEC §11 (pass 3). No confirmed Critical or High in M1 scope. Register: P-01 Closed for M1 core; P-04/P-06/P-14/P-15 Closed; P-12 lexical part Closed with N-01 residual; P-11 and P-13 Open (Low/Medium) pending pass 3.

### M2 design review (qa-engineer blind test plan, 2026-10-30; spec-only, no code)
31 spec findings A1-A31 resolved in AUDIT-SPEC section 4 (DEC-23). Security-relevant: A21 taint shedding via sessionId (High, spec fixed), A16 monitor_only executes on engine error (High, spec fixed), A11 key file creation/regeneration/ACL (High to Medium, spec fixed; key beside DB remains a documented residual because DB access implies key access), A5 hash round-trip (High, spec fixed), A15/A18 pre-evaluate ordering and prototype lookup (Medium, spec fixed), A27 fail-open drift (Medium, budget added), A26 best-effort stall (Medium, breaker added), A10 sink hygiene (Medium, allowlist added), A9 reason oracle and A14 lost deny evidence (accepted, documented). All remain Open until implemented and independently verified at the M2 gate.

### M2 gate pass 1 (security-engineer M2-01..M2-09; critical-reviewer MAJOR-1..4; 2026-10-31)
N-01..N-04 Closed (independent probes). No confirmed Critical or High. Medium: M2-01 malformed anchor accepted, M2-02 prefix deletion with forged checkpoint verifies ok, M2-03 key beside DB and Windows 0o600 no-op, M2-04 unbounded audit growth and fail-open under dead store; Low: M2-05 taint shedding edges (documented), M2-06 proto key accident, M2-07 guard best-effort ignores 250 ms cap (critical-reviewer MAJOR-1), M2-08 no prune retention floor, M2-09 residual invisible code points. Fixes specified in AUDIT-SPEC section 5; all Open until re-verified. Register: P-02, P-03, P-10, P-16, P-19, F-03 Closed for M2; P-07 Open (M2-01, M2-02); P-08 content leakage Closed, key location Open (M2-03).

### M2 gate re-verification (security-engineer, 2026-10-31)
Closed: M2-01, M2-03 (ACL verified; residual M2-11), M2-06, M2-07, M2-08, M2-09; N-01..N-04. New: M2-10 Medium Confirmed (pruned-history check bypassable via expectPruned/allowPruned with forged second checkpoint), M2-11 Low (ACL principal from env var; Everyone accepted; meta trusted), M2-12 Medium Confirmed (rate limiter lets 1000 junk calls suppress later deny and tool_result rows), M2-13 Medium/Low (taint shed via stale handle after eviction), M2-14 Low/Medium design (setTools reachable and unaudited). Fixes specified in AUDIT-SPEC section 6. No Critical/High. P-07 and P-21 Open until M2-10/M2-12 fixed; P-02 residual M2-13.

### M2 gate final (security-engineer pass 3, 2026-10-31): CLOSED for M2
M2-10, M2-11, M2-12 (cross-class), M2-13, M2-14 Closed with evidence. Open (not blocking): M2-21 [fixed in the production phase, DEC-46 and DEC-52] Medium/Low (single-class best-effort flood still hides later evidence of the same class; fix: coalesce repeated deny rows, per-session budgets; task T-4.5), M2-22a [fixed in the production phase, DEC-53] Low (evaluateAcl accepts any DOMAIN-qualified account with the same user name; compare full name or SID; task T-6.5), M2-22b Low [fixed in round r1, DEC-56] (tools_replaced row hashed names only), M2-05 Low (taint in-memory only, documented). Documented limits: chain unkeyed so tail truncation and full recompute are undetected without an external anchor; allowPruned accepts any pruning; key file beside DB by default (key_colocated warning); POSIX key mode and non-English icacls output untested. No confirmed Critical or High. This is not a claim that the system is secure.

### M3 gate pass 1 (security-engineer M3-01..M3-06; critical-reviewer; QA black-box; 2026-10-31)
No Critical/High. Medium M3-01 (client notifications/progress and initialize params forwarded unvalidated to the server: unpoliced data channel up to 1 MiB, no audit) Open. Low: M3-02 (U+2028/2029/0085 unescaped on output, desync of readline-based servers), M3-03 (proxy-written deny rows not accounted when rate-limited), M3-04 (server stderr unsanitised), M3-05 (pins optional and list-time only), M3-06 (process-tree cleanup, spawn exit code). Critical-reviewer majors: oversize result kills proxy, Windows launch/orphan processes, untested guarantees. Fixes specified in PROXY-SPEC section 9. Held: method confusion, duplicate-key smuggling (top-level rejected, nested last-wins = snapshot), id collisions, snapshot forwarding (NFC, __proto__ blocked), deep nesting (400k levels), 50 MiB no-newline, cancel races (200 rounds), canary leaks, no execution without prior decision row. Register: P-01, P-03, F-03 Closed through the proxy; P-09 Closed with documented residuals; P-17 Closed for M3 scope (no new runtime deps).

### M3 gate pass 2 re-verification (security-engineer, 2026-11-01)
M3-01..M3-06 Closed with evidence. P-01, P-03, F-03 Closed through the proxy; P-09 Closed with documented residuals (parallel already-decided calls, restart resets taint, unpinned tools warned only); P-17 Closed for M3 scope (no new runtime dependency; no dependency scan). New Low (open until fixed in section 10): M3-11 (one oversize server result fails all concurrent calls; fails closed, documented; accepted, DEC-57), M3-12 (client that never drains blocks shutdown; fixed in section 10, closed), M3-13 (PRYSM_PROXY_TEST_FATAL hook in production CLI; removed, closed). Not checked: SIGINT/SIGTERM on a real Windows console, memory at the 64 MiB line cap, CLI path of the synchronous spawn throw (lead found it exits 2 not 3), real third-party servers. No claim that the system is secure.

### M4 gate (CLI + static report) closed, 2026-11-02
security-engineer (2 passes): no Critical/High. M4-01 (--out names ending in dot/space) Closed, M4-03 (forged DB recursive view hang; schema allow-list on every open) Closed, M4-11 (anchor could not verify pruned stores and steered operators to --no-verify) Closed, M4-12 (ANALYZE statistics tables rejected) Closed, M4-02 (read-only opens leave -wal/-shm files) Open by design, documented. critical-reviewer (2 passes): MAJOR report named permit rules as the cause of a block Closed (outcome.deny_n plus shared src/explain), CLI non-rule-denial divergence Closed, test gaps added. Register: P-08 and P-10 Closed for M4 (no values, keys or absolute paths in CLI/report; HTML, terminal and JSON injection held under hostile rows built via raw store.append). Limits: symlink refusal not exercised on this OS; no real-browser testing of print or screen readers; forged-index/attached-schema tricks against checkSchema only partly probed; very large stores untested beyond 6000 rows. No claim that the system is secure.

## M5 security gate (security-engineer, independent; static inspection + one `npm run demo` run; no penetration testing)
Result: **no Critical, High or Medium finding.** Sample-app sandbox held in both the guarded and the unguarded executor (traversal, backslash, drive/UNC/`\?\`, ADS, device and 8.3 names, look-alikes, 5000-segment path); docs fixture binds 127.0.0.1 and reads nothing from disk; no shell spawns; no runtime dependencies or install scripts; 188 tracked files and 32 commits contain no key/env/db files or real credential patterns.
| Id | Sev | Finding | Status |
|---|---|---|---|
| M5-01 | Low | Committed bench results contained a personal Windows path (username) and machine fingerprint | Fixed: paths scrubbed from results, harness records `<path>/basename`, regression test `test/eval/privacy.test.ts`. CPU/RAM/OS description is kept deliberately (needed to interpret numbers). Username was already pushed in earlier commits: history is not rewritten (owner decision) |
| M5-02 | Low | Real username used as a test fixture; author email in commit metadata | Fixture renamed. Author email left as is (owner's account) |
| M5-03 | Low | `.gitignore` lacked `*.key` | Fixed (`*.key`, `*.pem`, `prysm-*.html`) |
| M5-04 | Low | Sample MCP server/direct executor returned raw error messages with absolute paths | Fixed: fixed text `tool error` |
| M5-05 | Low (potential) | Test/demo runs leave temp directories | **Fixed (production phase)**: the test helper removes its own old directories (exact prefixes plus a 6-character suffix, older than one hour, links never followed); accepted by the P1 re-review |
Not checked: planted symlink/junction in the workspace, non-Windows, orphan processes on failed runs, `npm audit`, whether the GitHub repo is public. Register: P-12 closed for the sample app, P-04 loopback-only, P-17 closed for M5 scope, P-08 Low items above.


## M6 final security review (security-engineer, independent; static inspection + project tests + local probes; no penetration testing, no npm audit)
Every register item marked fixed was re-read in current code and held (core, loader, guard, store, proxy, CLI, report). Findings:
| Id | Sev | Finding | Status |
|---|---|---|---|
| S-01 | Medium (confirmed) | `Math.min(...decisions.map(...))` in `store.verify()` threw RangeError above ~125,000 decision rows, so `verify-chain`, `anchor` and the report integrity check failed (exit 2, fail-closed) on large stores | Fixed (reduce instead of spread). Verified manually against the reviewer's 130,000-row store (`verify-chain` OK, count 130000); no regression test in the suite because building such a store takes about 50 s |
| S-02 | Medium (confirmed, design) | `guard.call(tool, args, ctx)` takes scopes, userId and provenance from the caller; untrusted code holding the guard can self-grant them (proxy path is safe: host flags) | **Mitigated by the host-only agent facet (DEC-43, DEC-54)**: `guard.forAgent(binding)` is the agent-facing object; identity is host-bound, the agent may only add taint, and the provenance callback sees the policy's own snapshot. The raw `guard.call` still trusts its caller by design, so hosts must give agents only the facet. Re-review: held for hosts that use `forAgent` |
| S-03 | Low-Medium | Backslash is treated as a separator on every OS; on POSIX `/work/secret/a\..\..\tmp` normalises outside the deny root. Only matters for POSIX hosts with tools that can create backslash-named entries | **Fixed (DEC-45, DEC-50)**: a backslash outside a drive-letter path makes the value unparseable; the review bypass is a regression test (`test/core/s03-s07.test.ts`). Re-review: held; it found the related drive-letter bypass F2, fixed by DEC-50 |
| S-04 | Low-Medium (potential) | `--allow-methods` / `--allow-server-requests` forward content without audit rows or taint | **Fixed (DEC-44, DEC-51)**: each forwarded request writes a `method_forwarded` row and its result taints the session (opt-out `--no-taint-forwarded`, recorded in posture). The re-review found it only partly fixed (F3: server error text and server-to-client messages); DEC-51 replaces forwarded error text and audits and taints allowed server requests and notifications |
| S-05 | Low | `guard.call` without a session uses an ephemeral state, so `taintsSession` tools do not taint later calls | **Mitigated (DEC-43)**: agent facets are always session-bound; host ephemeral calls that taint write one `ephemeral_taint_dropped` sink line. Re-review: mitigated; ephemeral taint is still dropped |
| S-06 | Low | Windows key file created with the inherited ACL before `icacls` tightens it; failure leaves `unprotected` key with a verify-time warning only | **Fixed (DEC-47)**: the key is written only into an already-protected file; the proxy refuses an unprotected key unless `--allow-unprotected-key`. Re-review: mostly fixed (F4, F5, F6, F11 open); all four addressed by DEC-53 |
| S-07 | Low | `path_within` with `case_insensitive:false` on Windows is bypassable by case variants (policy author choice) | **Fixed (DEC-45)**: deny-rule `path_within` always folds case. Re-review: held |
| S-08 | Low | Server `initialize.instructions`, tool descriptions and progress params are forwarded verbatim (prompt-injection channel to the client model); pins optional | **Mitigated (DEC-48)**: `instructions` dropped by default (`--forward-instructions` to opt in), tool text capped at 4096 characters; pins remain the full control and stay opt-in. Re-review: partial (F10); DEC-51 adds the `initialize` whitelist, nested schema caps, numbers-only progress and surrogate-safe cuts. Still a mitigation, not a control: capped text can still carry an injection |
| S-09 | Low | Stray empty `node_modules/@modelcontextprotocol`; `writeAtomic` temp file left after a crash; unthrottled proxy stderr lines for hostile server | **Fixed (production phase)**: stale `--out` temp files are swept (regular files only, links skipped); noisy proxy lines are throttled per kind and side, with counts flushed by a timer and at shutdown (F9). The stray directory is not in the repository |
Not checked: dynamic/penetration testing, `npm audit`, real MCP servers, SIGINT/SIGTERM on a real console, POSIX behaviour, junction/symlink behaviour of `--out`, `src/report/build.ts` aggregation (skimmed), git history for secrets (the M5 review covered it), repository visibility.

## P1 re-review (2026-11-20): security-engineer and critical-reviewer, independent, on commits a7e3fe2..6336534
Methods: static inspection of every `src/` change, the project's own checks (566 tests, typecheck, corpus), and local proof-of-concept scripts (Windows only; in-memory stores or scratch files). No penetration testing, no network scanners, no dependency audit. Both reviewers found no Critical or High issue; the security engineer found 3 Medium and 8 Low, the critical reviewer 4 major and 11 minor issues (overlapping). Each is listed once below with what changed afterwards. **The fixes in this table have not been re-reviewed by an independent reviewer.** Evidence for each fix is the named test; the suite ran green on the lead's machine before each push (587 tests, 2 platform skips), but the second reviewer saw one unrelated timing test fail once (fixed by DEC-55 commit fb25f54). The status column below is as of the first round; the second round (next section) revised F1, F8, F10, F11 and minor 5.

| Id | Sev | Finding | Status after the fix commits |
|---|---|---|---|
| F1 / minor 8 | Medium (PoC) | A real secrets hit plus one junk value was explained as "a value could not be interpreted", misleading triage (block still held) | Fixed (DEC-54). `test/core/f1-f2.test.ts` |
| F2 | Medium (PoC) | Deny root `C:/Windows` did not cover `/Windows/...`, which Windows resolves against the current drive | Fixed (DEC-50), both directions, deny rules only. `test/core/f1-f2.test.ts`; corpus relabel path_traversal-93 (reason only), LEAD-DERIVED |
| F3 / MAJOR 2 | Medium | Server error text to a forwarded request reached the client without taint; allowed server requests and notifications were neither audited nor tainted | Fixed (DEC-51). `test/proxy/s04-forwarded.test.ts` (real JSON-RPC error with injected text; server request; server notification) |
| F4 / MAJOR 1 | Low (PoC) | Key protection taken from the temp file in a race; a pre-existing protected key with a new database was refused | Fixed (DEC-53). `test/store/s06-key.test.ts` (new-database cases, race, proxy start) |
| F5 | Low (potential) | Temp key file reopened by path, so a writer to the key directory could swap it | Fixed (DEC-53): write through the `wx` descriptor, same device and inode required before and after linking. Swap test in `s06-key.test.ts` |
| F6 | Low | A crash could leave `<key>.tmp-*` holding the key | Fixed (DEC-53): swept when older than ten minutes. Test in `s06-key.test.ts` |
| F7 / minor 9 | Low (potential) | Provenance callback saw the raw input, not the normalised snapshot; a clone failure passed `undefined` | Fixed (DEC-54). `test/guard/agent-facet.test.ts` |
| F8 / minor 10 | Low | One global novelty reserve that agent-chosen signatures could use up; forwarded rows shared the pre_evaluate budget | Fixed with a residual (DEC-52). `test/guard/m2-21.test.ts` |
| F9 / minor 11 | Low | Throttle counts lost when a burst stopped; client and server lines shared a bucket | Fixed. Test in `s04-forwarded.test.ts` |
| F10 / minor 12 | Low | Text caps partial (initialize fields, nested schema text, progress message, surrogate split) | Fixed as a mitigation (DEC-51). `test/proxy/s08-text.test.ts` |
| F11 / minor 7 | Low (PoC) | M2-22a still open (`OTHERDOM\<same name>` accepted); localised Windows names fail closed | Fixed (DEC-53): qualified user matched exactly; SYSTEM and Administrators removed by SID at creation. `test/store/v13.test.ts`. The real ACL on the lead's machine after the change was checked by hand: only `DOMAIN\user:(R,W)` |
| F12 | Info | Forwarded method names over 64 characters logged as `?`; test sweep used `stat` | Fixed (128 characters; `lstat`) |
| MAJOR 3 | (docs) | The differential is not independent for POLICY-SPEC 14: the reference was edited by the same author in the same commits as production | Accepted and disclosed in BENCHMARK and POLICY-SPEC 14: for section 14 (and 14.4) the differential only shows the two implementations agree, not that either is right |
| MAJOR 4 | (docs) | BENCHMARK 4a reported 0/85 false positives only against the lead's relabels | Corrected in BENCHMARK 4a: against the blind labels, 2 of 87 expected-permit cases are now denied |
| minor 5 | Low | Windows handle race on the temp key file | Not closed (second review N4): the descriptor-bound write stops swapping the file, not a handle opened on it before icacls runs. Documented residual |
| minor 6 | Low | `linkSync` needs hard links (FAT/exFAT, some shares fail with `io`) | Documented as a residual (DEC-53, AUDIT-SPEC 11) |
| minor 13 | (tests) | Vacuous S-06 proxy test, a `'\\n'` literal test, timeout instead of a JSON-RPC error, no flag-parsing tests | Fixed: the S-06 proxy test now checks the refusal, the opt-out, the sink line and the posture row; `test/proxy/p1-flags.test.ts` |
| minor 14 | (docs) | Register, TASKS, README stale; API additions undocumented | Fixed: this register, TASKS, README, CHANGELOG.md |
| minor 15 | Low | Taint applies to every allow-listed method, with no per-method exception | Accepted: one switch (`--no-taint-forwarded`) for now; a per-method list is a possible later option |

Residual risks after these fixes (not exhaustive): the raw `guard.call` trusts its caller (hosts must hand agents only `forAgent`); capped server text can still carry a prompt injection (pins are the only full control and stay opt-in); (superseded: see the second re-review section for the current residual list); key creation needs a filesystem with hard links; localised Windows with a key created by an older version may be judged unprotected until the key is recreated; POSIX and macOS behaviour was checked only by CI, not by the reviewers.

## Second P1 re-review (2026-11-20): security-engineer and critical-reviewer, independent, on commits 6336534..be11400
Methods as before (static inspection, project checks, local PoC scripts on Windows; no penetration testing, no dependency audit). Neither reviewer found a Critical or High issue. Both found that four first-round fixes were weaker than this register said. Fixes: commits a6762f3, c657431, fb25f54 (DEC-55). **These fixes have not been independently re-reviewed.** After them: 595 tests, 593 pass, 2 platform skips; corpus 563/563; differential seed 20261102 0 disagreements; benign set unchanged (16 of 306).

| Id | Sev | Finding | Status |
|---|---|---|---|
| N1 / B (F8) | Low-Medium (PoC) | Signature sets were shared by all classes and filled even by dropped rows; about 5000 server-chosen notification method names made a later policy denial leave no row and spent the reserve on repeats. The first-round forwarded-budget test passed without the fix | Fixed (DEC-55): per-class sets, recorded only for written rows, a full set makes nothing new. `test/guard/m2-21.test.ts` reproduces the PoC and was checked to fail on the previous code |
| N3 / A (F1) | Low (PoC) | The per-rule "genuine match" flag mislabelled the reverse case (a path check that held only through an uninterpretable value read as certain), and the first-round test asserted that | Fixed (DEC-55): per argument check; explanation reworded. `test/core/f1-f2.test.ts` |
| N2 / C (F11) | Low (potential) | The user principal came from `USERDOMAIN`, with a silent fallback to the old suffix match; a wrong value could grant the key to another account; no test pinned the fix | Fixed (DEC-55): principal from the process token (`whoami`), SID grant, fail closed when unreadable. `test/store/identity.test.ts` (Windows-only cases skip elsewhere) |
| D | Low (code reading) | A new key was recorded as protected on the temp file's verdict, which icacls produced by path | Fixed: the linked key file is always judged. Test in `s06-key.test.ts` |
| N4 / minor 5 | Low (code reading) | A handle opened on the temp key file before icacls tightens it can read the key bytes later | **Open, documented residual**: Node cannot create a file with a protected descriptor. Keep the key directory readable only by the user |
| E / N6.1 | Low | Leftover temp files were swept only when a key was created | Fixed: swept on every writable open. Test in `s06-key.test.ts` |
| F / N5 (F10) | Low | Cutting `pattern`/`enum`/`const` strings changed their meaning; keys were not capped; an invalid `protocolVersion` was replaced with an invented one | Fixed (DEC-55): only description/title are shortened, anything else hides the tool; keys over 256 hide the tool; invalid `protocolVersion` refused. `test/proxy/s08-text.test.ts` |
| N6.4 | Low | Allow-listed client notifications forwarded to the server were not audited | Fixed: `method_forwarded` row, `to_server`, no taint. Test in `s04-forwarded.test.ts` |
| N6.2 | Info | Key file owner is never checked (an attacker who can write the key directory could pre-create a key it owns) | Accepted: an attacker with write access to the key directory already defeats the store; documented |
| N6.3 | Info | Forwarded error codes pass any 32-bit integer the server chooses (tiny covert channel) | Accepted |
| G, H, I | nits | Missing "minor 8" label; "throws" on mutation only in strict-mode hosts; root `/` and `C:/` examples missing from POLICY-SPEC 14.4 | Fixed in the docs |
| bench | (test) | `test/bench/bench.test.ts` warm-up bound of 2 ms failed once under load | Bound set to 4.5 ms, below the 5 ms it detects |

Residual risks after the second round (not exhaustive):
- the raw `guard.call` trusts its caller, so hosts must hand agents only `forAgent`;
- capped server text can still carry a prompt injection; pins are opt-in and cover only name, description and inputSchema, not all model-visible metadata or runtime behaviour;
- within one best-effort class, a party that chooses the signature (a server, for forwarded rows) can exhaust that class's per-signature guarantee; drops stay counted;
- the Windows handle race on the temp key file (N4);
- the key file owner is not checked;
- key creation needs hard links;
- on Windows the key is judged unprotected if `whoami` cannot be run;
- a key created on localised Windows by an older version may be judged unprotected until it is recreated;
- the differential does not model `matched_unparseable`, so explanations are covered by tests only;
- POSIX and macOS behaviour is checked only by CI.

## Round r1 (2026-12-01): open items and a first-pass re-read of the DEC-50..55 commits
Method: the author of the r1 fixes re-read the DEC-50..55 diff (be11400..1f17358) and ran the project's tests. No independent reviewer was involved, so this is **not** an independent re-review. Static reading, the project's tests and local probes only. No penetration testing, no dependency audit. This section records evidence found; it makes no claim of security. The independent follow-up is recorded in the next section.

| Id | Sev | Finding | Status |
|---|---|---|---|
| R1-1 / M2-22b | Low | An exposed, unpinned tool whose description or schema changed under the same name left no tools_replaced row | Fixed (DEC-56): row carries defs_hash; `test/proxy/m2-22b.test.ts` fails on the previous code. Annotations and outputSchema are not in the hash |
| R1-2 | Low (found by the D: baseline run) | Key ACL `(R,W)` has no DELETE: the owner could not remove its own key where it lacked delete-child rights on the parent; 4 tests failed and a temp link was left | Fixed (DEC-56): `(R,W,D)`. `test/store/identity.test.ts` |
| R1-3 | Low | Strings under enum/const/default/examples were shortened when their inner key was description or title, changing the literal | Fixed (DEC-56). `test/proxy/s08-text.test.ts` |
| R1-4 | Low | A failed whoami was cached for the process, so one timeout failed every later key check closed | Fixed (DEC-56). `test/store/identity.test.ts` |
| M2-05, M3-11, M4-02 | Low | See DEC-57 | Accepted with reasons; M4-02 reproduced |
| M3-12, M3-13 | Low | Register entries were stale | Closed (already fixed and tested) |

Read and found no defect in: the per-argument explanation flag (DEC-54 / DEC-55 revision), per-class signature sets (DEC-55), the temp-file sweep (age-gated, name pattern and regular files only), protocolVersion refusal, forwarded client notification rows. Not covered: Windows ACL behaviour on localised systems, POSIX and macOS (CI only), real third-party MCP servers.


## Independent round r1 review (2026-12-01)
Static inspection of the r1 diff and DEC-50..55 paths, targeted Windows tests and the project checks; no penetration test, third-party server, localised Windows, or POSIX/macOS execution. Three added tests were first run against the previous code and failed, then passed with DEC-58.

- **R2-1, Low, fixed:** title, annotations and outputSchema changed without a `tools_replaced` row or list-change notification. The audit/list hash covers all whitelisted fields; legacy policy pins still exclude those three fields (DEC-58).
- **R2-2, Low, fixed:** a property named `default` or `enum` was mistaken for a literal subtree and could hide the tool. Schema maps are distinguished from keywords.
- **R2-3, Low, fixed:** an unknown schema keyword containing an over-long `description` was shortened, potentially changing extension data. Unknown subtrees and annotations now fail closed on long strings.
- **ACL:** the added DELETE right belongs to the same trusted account; any additional unprivileged ACE remains rejected. Directory protection, file owner validation and the Windows creation handle race remain deployment limits.
- **M2-05 / M3-11 / M4-02:** retain acceptance, with the sidecar content claim corrected in DEC-57; a live WAL can contain event data.
- **DEC-50..55 review:** inspected lexical path and URL matching, per-predicate deny uncertainty, snapshot/provenance and sticky session taint, registry swap and decision-before-execute failure paths, and forwarded-message taint. No additional confirmed bypass was found in this pass. The matchers depend on sink parity and symlink/junction containment; taint does not cover already-decided concurrent calls or survive a restart.

## Round r2 (2026-12-01): independent review of the DEC-58 changes (reviewer is not the author of 545a784)
Static reading of commit 545a784 and its tests, hand-built Windows directories, the project's tests. No penetration test, no third-party MCP server, no localised Windows, no POSIX or macOS run. The r2 changes were subsequently reviewed in r3 below. This records evidence; it makes no claim of security.

| Id | Sev | Finding | Status |
|---|---|---|---|
| R2-4 | Info | Schema traversal: no way found to change the meaning of a schema or to show uncut prose to the client | No change (DEC-60) |
| R2-5 | Low (availability) | Draft-07 `dependencies` schemas and `annotations.title` over 4096 characters hid the tool | Fixed (DEC-60); `test/proxy/s08-text.test.ts` fails on the previous code |
| R2-6 | Low | The ACL test did not exercise deletion on a restricted directory | Fixed (DEC-59); the test fails with `(R,W)` and passes with `(R,W,D)` on a Modify-only directory |
| R2-7 | Medium-Low (accepted) | Pins do not cover title, annotations, outputSchema; `--require-pins` does not stop changes to them | Accepted with upgrade path (DEC-61); audit and notification are evidence only |
| R2-8 | Low-Medium (open) | Definition churn writes one durable `tools_replaced` row and one notification per refresh, with no rate limit (a counter in a description is enough) | Open residual (DEC-62) |
| R2-9 | Medium | Failed registry append kept old registry but still allowed calls | Fixed in DEC-64; the row is never silently skipped |
| R2-10 | Info | Delete-child on the key directory lets a privileged or Full-control principal remove or replace the key; a short-id collision can let a replacement pass | Corrected and strengthened in DEC-63; legacy and metadata-tamper limits remain |
| R2-11 | Info | A call already decided and executing when a taint tool is dispatched is not stopped | Inherent, documented (DEC-62) |


## Independent final r3 review (2026-12-01)
Static inspection, targeted Windows tests and the project checks; no penetration test, real MCP server or POSIX/macOS execution.

- **R3-1, Medium, fixed:** different keys sharing a 32-bit key id were accepted, and a read-only supplied key was not checked. Writable stores now record and check the full digest; see DEC-63 for legacy, downgrade and weak-key limitations. `test/store/key-id-review.test.ts` failed on r2 and passes now.
- **R3-2, Medium, fixed:** after a registry refresh audit failure, the old registry could execute the changed server tool. Calls and listings are withheld during and after failed refreshes until a successful audited refresh (DEC-64); `test/proxy/m2-22b.test.ts` failed on r2 and passes now. Calls already dispatched and unannounced changes remain outside this gate.
- **R2-8, Low-Medium, open:** definition churn can flood audit and notifications. DEC-65 compares alternatives and recommends a bounded, fail-closed coalescing interval for an owner decision.
- **Schema and pin coverage:** no additional applicator defect confirmed; long unknown extension data can hide a tool. Existing pins still exclude title, annotations and outputSchema; DEC-65 records a versioned full-pin upgrade path.
- **Deny, taint and audit:** reviewed snapshot, deny quantification and uncertainty, taint ordering and audit-before-execute; no additional confirmed bypass beyond R3-2. Sink path/URL parity, taint reset and already-dispatched concurrent calls remain deployment limits.

## Round r4 (2026-12-01): independent review of 4d1b581 (key identity) and 77d44f4 (registry freshness)
Reviewer is not the author of those commits. Static reading, side-by-side runs of the previous and current store code, fixture-server tests. No penetration test, no real third-party MCP server, no localised Windows, no POSIX or macOS run. The r4 changes (589f893 and the commit after it) have not been independently reviewed. This records evidence; it makes no claim of security.

| Id | Sev | Finding | Status |
|---|---|---|---|
| R4-1 | Info | Key migration: atomic upgrade, mixed old/new binaries work, no silent key creation, no lockout of an untampered store | No change; two tests added (DEC-66) |
| R4-2 | Low (residual) | First legacy upgrade trusts a 32-bit id; deleting `key_id_full` downgrades; older binaries ignore the full digest; the digest is an offline oracle for low-entropy supplied keys | Open, stated precisely (DEC-66) |
| R4-3 | Medium-Low (availability) | After a failed registry refresh a client that only calls tools was refused indefinitely | Fixed (DEC-67); test fails on the previous code |
| R4-4 | Low (availability) | Calls refused while any refresh was in flight | Fixed (DEC-67): bounded wait; test fails on the previous code |
| R4-5 | Low | A retry started by a call dropped its list_changed | Fixed (DEC-67); test fails on the previous code |
| R4-6 | Info | Calls already dispatched, and unannounced server changes, are outside the gate | Documented (DEC-64, DEC-67) |
| R4-7 | Low-Medium | Definition churn throttle | Implemented as an opt-in, default-off limit (DEC-68); default behaviour still unbounded; owner confirmation of the option pending |
