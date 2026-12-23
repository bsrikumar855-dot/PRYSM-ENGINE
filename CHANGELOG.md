# Changelog

All notable changes. Dates are UTC. Decisions (DEC-nn) are in `docs/auto-builder/DECISIONS.md`; findings (S-nn, F-nn, M-nn) in `docs/auto-builder/SECURITY-REVIEW.md`.

## Unreleased (packaging, 2026-12-23)

Not published.

- The package is now `prysm-engine` with the command `prysm`, built to `dist/` (`npm run build`, run by `prepack`). `prysm proxy ...` runs the MCP proxy.
- Development dependency: TypeScript 5.7 or newer (for `rewriteRelativeImportExtensions`).
- CI packs, installs and exercises the tarball on Ubuntu, Windows and macOS (`npm run smoke:package`).

## Unreleased (production phase, 2026-12-01; DEC-68)

Not published. Not independently reviewed.

- Proxy: new opt-in flag `--min-definition-interval-ms N` limits registry swaps (durable rows and `list_changed`); changes inside the interval are deferred and coalesced, counted in `suppressed`. Off by default; default behaviour unchanged.

## Unreleased (round r4, 2026-12-01; DEC-66, DEC-67)

Not published. Not independently reviewed.

- Proxy: a call that finds the tool registry unresolved now waits (up to `--ready-timeout-ms`) for the refresh in flight, or retries a failed one at most once a second, instead of being refused until a client list request or server notification; a retry started by a call also sends `notifications/tools/list_changed` when the listing changed.
- Docs: key identity migration reviewed with the previous and current store code side by side, residuals restated (DEC-66).
- Tests: legacy-store refusal leaves identity rows untouched, tampered full key id, call-only recovery, waiting call, fixture option `--list-delay`.

## Unreleased (independent r3 review, 2026-12-01; DEC-63 to DEC-65)

- Writable stores add and check a full key digest; supplied keys are checked on read-only opens. Existing short-only stores upgrade on the first successful writable open, with the legacy and metadata-downgrade limitations in DEC-63.
- A pending or failed registry refresh now blocks new tool calls and listings until a successful audited refresh, preventing use of stale registry permissions after an announced change.
- Definition churn remains open; DEC-65 records options and a recommendation.

## Unreleased (round r2, 2026-12-01; DEC-59 to DEC-62)

Not published; reviewed in r3.

- Proxy: draft-07 `dependencies` schemas keep their capped descriptions and `annotations.title` is shortened instead of hiding the tool.
- Docs: pins still cover only name, description and inputSchema (accepted, DEC-61); definition churn writes a durable row and a notification per refresh without a rate limit (open residual, DEC-62); precise key-directory and taint limits (DEC-59, DEC-62).
- Tests: key removal on a Modify-only directory, pinned-tool metadata change, failed registry append on a metadata-only change.

## Unreleased (independent r1 review, 2026-12-01; DEC-58)

- Registry change audits and list-change notifications now cover title, annotations and outputSchema as well as the existing fields. Policy pins remain unchanged and do not protect those three fields.
- Schema property names such as `default` and `enum` no longer hide a tool solely because their schema description is long. Unknown schema keyword subtrees and annotations are treated as data, so long strings there hide the tool rather than being changed.
- Draft-07 tuple `items` schemas keep their capped descriptions instead of hiding the tool.
- Clarified SQLite sidecar content, session-taint and key-directory protection limits.

## Unreleased (round r1, 2026-12-01): open hardening items (DEC-56, DEC-57)

Not published. These changes have not been independently reviewed.

### Behaviour changes

- **Proxy audit:** a changed definition (description or input schema) of an exposed tool under the same name now writes a `tools_replaced` row; rows carry a new `defs_hash` field (M2-22b).
- **Proxy listing:** an over-long string under `enum`, `const`, `default`, `example` or `examples` hides the tool instead of being shortened.
- **Key file on Windows:** the owner entry is `(R,W,D)` instead of `(R,W)`, so the owner can delete its key; a failed `whoami` lookup is no longer remembered for the process.

### Docs

- M2-05, M3-11 and M4-02 accepted with reasons; M3-12 and M3-13 closed as already fixed (DEC-57).

## 0.1.1 (2026-11-20): fixes from the second independent re-review (DEC-55)

Not published to npm. These fixes have not been re-reviewed independently.

### Behaviour changes

- **Explanations:** a denial is explained as uncertain when any argument check of the rule held only through a value that could not be interpreted, even if another check genuinely matched. The 0.1.0 rule could present such a block as certain. The wording now says the condition is uncertain, not that nothing matched.
- **Audit under flooding:** best-effort signature tracking is per class, and only rows actually written count. In 0.1.0, about 5000 server-chosen notification names could make a later policy denial leave no row.
- **Key file on Windows:**
  - the principal comes from the process token (`whoami`), never from `USERDOMAIN` or `USERNAME`;
  - the key is granted to the token SID;
  - if the token cannot be read, the key is judged unprotected and the proxy refuses to start unless `--allow-unprotected-key`;
  - `whoami` and `icacls` run from System32 by absolute path.
- **Key file on every platform:**
  - a newly created key is judged on the linked file;
  - temp leftovers are swept on every writable open.
- **Proxy:**
  - only `description` and `title` strings in tool schemas and annotations are shortened; any other over-long string, an over-long key or deep nesting hides the tool instead of being cut;
  - an invalid `protocolVersion` from the server is refused instead of replaced;
  - long server names are truncated instead of replaced;
  - forwarded client notifications are audited.

### API additions

- `currentAclUser()` and `parseWhoami()` exported from the store module.

### Migration notes

- On Windows, a proxy run where `whoami.exe` cannot be started (for example a stripped container) now refuses an existing key as unprotected. Use `--allow-unprotected-key` only if you accept that.
- MCP servers with schema `pattern` or `enum` strings over 4096 characters are no longer listed.

## 0.1.0 (2026-11-20): production hardening (P1)

First tagged version. Not published to npm (`package.json` stays `private`). This is not a claim that PRYSM is secure or complete: see the residual risks at the end of SECURITY-REVIEW.md.

### Behaviour changes (may change decisions or what reaches the client)

- **Deny rules match more paths** (POLICY-SPEC 14):
  - a backslash outside a drive-letter path makes the value unparseable (S-03, DEC-45);
  - deny-rule `path_within` always compares case-insensitively (S-07, DEC-45);
  - a drive letter on only one side is ignored, so `C:/Windows` also covers `/Windows/...` and `/workspace/secrets` covers `C:/workspace/secrets/...` (F2, DEC-50).

  Permit rules are unchanged, so these can only turn permits into denials. Four corpus labels changed as a result; they are marked LEAD-DERIVED (BENCHMARK 4a).
- **Proxy, forwarded traffic** (S-04, F3; DEC-44, DEC-51):
  - every request forwarded with `--allow-methods` writes a `method_forwarded` audit row, and its result taints the session;
  - allowed server requests and notifications are audited (`direction: "to_client"`) and taint the session;
  - a forwarded method's server error reaches the client as `{code, message: "Server error"}` only.

  `--no-taint-forwarded` turns the taint off, and that choice is recorded in the posture row.
- **Proxy, server text** (S-08, F10; DEC-48, DEC-51):
  - `initialize.instructions` is dropped unless `--forward-instructions`;
  - `initialize` passes only `protocolVersion`, the tools capability and capped `serverInfo`;
  - tool `title` and `description`, and every string nested in schemas and annotations, are capped at 4096 characters;
  - a tool whose schema is still over 64 KiB is not listed;
  - progress for a call in flight carries numbers only.
- **Proxy, key file** (S-06; DEC-47, DEC-53): the proxy refuses to start on an unprotected key file (exit 2, `key_unprotected`) unless `--allow-unprotected-key`.
- **Key creation** (DEC-47, DEC-53, DEC-49):
  - the key is written only into an already-protected file, through the descriptor that created it, and is then hard-linked into place;
  - this needs a filesystem with hard links;
  - on Windows the user must match as `DOMAIN\user`, and explicit SYSTEM and Administrators entries are removed by SID.
- **Best-effort audit rows** (M2-21, F8; DEC-46, DEC-52): a flood of one kind of denial can no longer hide a different one:
  - each class has a 64-row novelty reserve;
  - the first row of each new (class, tool, reason) in a window is always written, up to 512 per window;
  - forwarded-method rows have their own budget.
- **Explanations** (DEC-46, DEC-54): a denial caused only by a value that could not be interpreted says so; a rule that genuinely matched is never explained that way.
- **Proxy sink lines** (S-09, F9): noisy lines are throttled per kind and side, and suppressed counts are written by a timer and at shutdown.

### API additions

- `Guard.forAgent(binding)` returns an `AgentGuard` (`sessionId`, `tainted`, `call(tool, args, opts?)`) with host-fixed identity:
  - the only call option is `sessionTainted: true`;
  - the optional `provenance(tool, args)` callback receives the frozen, normalised snapshot;
  - a callback that throws makes the call `invalid_request`.

  New exported types: `AgentGuard`, `AgentBinding`, `AgentCallOptions` (S-02, DEC-43, DEC-54).
- `GuardAdmin.recordForwarded(method, sessionId, direction?)` and the type `ForwardDirection` (`'to_server' | 'to_client'`).
- `Decision.matched_unparseable: readonly string[]`, and decision rows carry `outcome.unparseable` when it is non-empty.
- `openStore({ requireProtectedKey: true })` and `StoreError` code `key_unprotected`.
- Proxy options `taintForwarded`, `forwardInstructions` and `allowUnprotectedKey`, the matching CLI flags, and proxy config error code `key_unprotected`.
- The `proxy_config` posture row gains `taint_forwarded`, `forward_instructions`, `allow_unprotected_key` and `key_protection`.

### Migration notes

- Hosts that hand `Guard` to agent code should hand `guard.forAgent({...})` instead; the raw `guard.call` still trusts its caller.
- Policies that relied on a deny root with a drive letter **not** covering drive-less paths (or the reverse) now deny those paths.
- Clients that read server error messages for forwarded methods now see `"Server error"`.
- An existing key file created on localised Windows by an earlier version may be judged unprotected; recreate it (move the old key aside, keep it for verifying old stores).
- A proxy whose key lives on FAT/exFAT or a network share without hard links cannot create a key; create it on a supporting filesystem.

### Project

- CI on GitHub Actions: Ubuntu, Windows and macOS, Node 24. It runs the typecheck, tests, corpus, accuracy evaluation, one differential seed and the demo.
- Independent re-review on 2026-11-20, by the security engineer and the critical reviewer; its findings and the fixes are in SECURITY-REVIEW.md. The fixes made after it have not been re-reviewed.
- Benchmark disclosures corrected:
  - against the blind labels, 2 of 87 expected-permit corpus cases are now denied;
  - the differential is not independent for POLICY-SPEC 14.

## 0.0.0: MVP (M0-M6)

Delivered milestones M0 to M6; see `docs/auto-builder/DELIVERY-REPORT.md`.
