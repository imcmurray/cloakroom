# Cloakroom — Threat Model & Privacy Analysis

**Security goal:** the server (and any network observer) never obtains the user's real sensitive data or the original↔placeholder mapping in plaintext. The tool must be trustworthy to a paranoid security engineer who assumes the host is hostile.

## Trust boundaries

| Component | Sees plaintext? | Sees mapping? | Notes |
|---|---|---|---|
| Browser tab (JS) | yes | yes | Trusted compute. Everything sensitive happens client-side. |
| Web Worker | yes | yes | Same origin; isolates CPU-heavy detection from the UI thread. |
| localStorage (session-restore) | no | encrypted | Opt-in only. Snapshots (tabs, mappings, vocabulary) are AES-256-GCM under a user passphrase (PBKDF2 600k) before touching storage; the key lives only in memory, so every reload requires the passphrase. Plaintext metadata is limited to saved-at + tab count. Auto-expires after 7 days; one-click panic clear. |
| `cloak` CLI process | yes | yes | Same trust position as the browser tab: local, zero runtime deps, no network. Passphrase via `$CLOAK_PASS` or hidden TTY prompt — never argv. |
| `cloak wrap` child command | sees *sanitized* stdin+args | no | The wrapped LLM CLI gets decoys; mapping lives only in the wrap process's memory (ephemeral by default). The command is started without `CLOAK_*` environment variables. |
| Claude Code hooks | yes (they do the redaction) | yes | Run locally per tool call. Guard never persists anything; sanitize/restore keep the mapping in the session bridge. Sanitize/restore take turns on the session bridge through a lock file and fail closed if they cannot get it in time. Fail CLOSED when misconfigured or on error (withhold output / deny the call; exit 2 if no response can be built). A command that would receive restored real values always needs the user's approval; a file write needs it in two cases (item 11). |
| `.cloak` bridge file | no | encrypted | AES-256-GCM, PBKDF2-SHA256 600k. |
| `<bridge>.key` session keyfile | no | **decrypts the session bridge** | Hook-mode only (never interactive CLI). Mode 0600, git-ignored. Anyone who can read it can decrypt the *session* bridge — near-zero marginal risk vs. `$CLOAK_PASS` already in the same user's process env. Deleted at session end, with any leftover temp files of it, by the transparent profile's `SessionEnd` hook (`cloak hook end`); a crash skips that, so then run `cloak hook end`, or delete `<bridge>.key` and any `<bridge>.key.*.tmp` by hand. Exported/shared bridges stay passphrase-only. |
| Term pack files | no plaintext *data* — but the term list itself is sensitive | no | A pack enumerates the names you protect. Treat as an internal document; never commit a real one publicly. Configured-but-unreadable packs are a hard error (CLI) and fail closed (hooks). |
| Static host / CDN | **no** | **no** | Serves assets only. Assumed hostile. |
| Optional Worker | **no** | **no** | Aggregate opt-in counts only. |
| The LLM you paste into | sees *sanitized* text | no | Gets decoys, never originals. |

## Primary threats & mitigations

1. **Malicious/compromised server swaps in exfiltrating JS.** This is the hardest threat for any "client-side" web tool. Mitigations: ship as a self-hostable static bundle; publish a **Subresource Integrity** manifest and reproducible builds; offer the **PWA/offline** mode (updates wait for the user's *Update now*, so a new deploy never swaps itself into a running app; it is not a version pin, since the browser installs a waiting update once every app window is closed) and **browser extension** (extensions are reviewed and version-pinned, dramatically shrinking this surface); strict CSP with `connect-src 'none'` (or `'self'` only) so injected code can't phone home. Document that maximum assurance = self-host or extension.
2. **Mapping leakage at rest.** Mapping is in-memory by default; persistence is opt-in and always encrypted (bridge files, and the browser's session-restore — passphrase-derived key held only in memory, 7-day auto-expiry, one-click panic clear, shipped).
3. **Wrong/partial sanitization (false negatives).** A missed secret is the worst failure. Mitigations: conservative high-recall detectors, an always-visible **audit panel** showing exactly what was replaced (masked), a manual select-to-redact tool, and a pre-copy "looks-unsanitized?" scan that warns on residual high-entropy strings.
4. **Reversal ambiguity / cascade substitution.** Solved structurally by single-pass longest-first alternation reversal (see `engine.ts`), unique-decoy enforcement, and consistent per-value mapping. Decoys are drawn from `crypto.getRandomValues` independently of the original, so a decoy carries no information about the value it replaces; consistency comes only from the mapping.
5. **Decoy mistaken for real data downstream.** Reserved/test ranges (RFC 5737/2606, area-900 SSN, test BIN) make decoys identifiable as non-real, reducing the chance someone acts on a fake IP/card.
6. **Context loss in AI responses.** The model may paraphrase, translate, or drop a placeholder so reversal can't re-anchor it. `reverseGaps()` flags placeholders absent from the response; UI warns the user which items couldn't be restored. `token` mode reduces (not eliminates) this; realistic mode keeps decoys "echoable."
7. **Side channels.** No analytics by default; no third-party scripts; clipboard and file reads stay local. Telemetry, if ever added, is opt-in aggregate counts with no content.

## Agent-boundary threats (CLI / Claude Code surfaces)

8. **A model-invoked tool is always too late.** Any sanitizer the agent *calls* (MCP tool, Bash command) runs after the agent already has the text in context. Enforcement must sit at the tool boundary — the Claude Code hooks (`PostToolUse` output rewrite, `PreToolUse` input rewrite/deny) — not in a tool the model chooses to use. This is why the deliberately-skipped MCP server would omit `restore` entirely.
9. **Misconfiguration must not fail open.** If the transparent profile is installed but its env is missing, or a configured term pack is unreadable, the hooks withhold output / deny the call rather than silently pass raw secrets. The same holds for internal errors (including the guard, which used to allow on error) and malformed events (exit 2, Claude Code's blocking error). A hook that never returns also fails open — Claude Code kills it at its timeout and lets the call through (GHSA-4334-p9gq-hpqf) — so every hook runs under its own deadline (`--deadline`, default 20 s, below the profiles' 30 s `timeout`) and fails closed when it passes. A silent no-op sanitizer is worse than a loud broken one. These guarantees apply to the calls a hook runs on; failed calls are item 12.
10. **Decoy re-detection.** Scanners would flag Cloakroom's own reserved-range decoys as secrets (a decoy IP *is* an IP). `isLikelyDecoy()` recognizes the reserved ranges so already-sanitized text doesn't re-trip guards. For URLs and hostnames it compares the parsed host with `example.com`, `example.org`, `example.net` (and their subdomains) or `.test`. And because those ranges are reserved, a real value can never be misclassified as a decoy.
11. **Restored values leaving through commands.** Restoring into a Write/Edit puts real values where the user asked for them, usually without a prompt. A write needs approval in two cases: it restores at least one decoy and also holds a reserved-range value that is not in the session mapping, or it restores more than 25 distinct values. The reason names value types and counts only. Each call is judged on its own, so values spread over many separate small writes are not noticed; watch for unexpected runs of file writes. Restoring into a Bash command is different: the command can transmit them, and the model choosing that command may have been steered by injected content it read. So a restored command always requires the user's approval (`permissionDecision: "ask"`, which also holds under bypass permissions), and the approval reason names value types only, since the model can see it.
12. **Failed calls skip the output hooks.** `PostToolUse` does not run for a failed call, and `PostToolUseFailure` cannot rewrite anything. *Covered:* a `PreToolUse` hook on `Bash` makes a failing command report its exit code as ordinary output, so guard/sanitize check it; commands that cannot be rewritten safely are denied. *Not covered:* error text from commands that time out or are interrupted, from a shell ended inside a sourced file or by a dynamically built command name, and from failed PowerShell, Grep or MCP calls gets only a warning that it was not checked. Successful PowerShell output is not checked at all, and neither is output streamed by other tools, such as a monitor. See [`CLAUDE-CODE.md`](CLAUDE-CODE.md#failing-commands).
13. **What the guard profile covers.** The guard profile limits what the model sees; it does not inspect what commands send out.

## Honest limitations

- A determined hostile host serving JS can defeat any pure-web client-side tool on the *first* load, and an installed PWA picks up whatever the host serves once its windows are closed and it's back online; that's physics, not a bug. Self-host / extension are the real-assurance paths and must be promoted as such. (The PWA used to update itself silently, `registerType: 'autoUpdate'`; it now asks.)
- Free-text **names/orgs** detection is inherently imperfect; user-declared terms and opt-in NER are the reliable levers, and the audit panel keeps the human in the loop.
- This tool reduces leakage; it is **not** a guarantee that sanitized text is safe to share. Say so plainly in the UI.

## Edge cases handled / to handle

- **Repeated values** → one consistent decoy (done). Consistency comes from the mapping: within a call, and across calls via a prior mapping.
- **Overlapping matches** (e.g. an email inside a URL) → the whole overlapped text is covered; longer secrets and URLs keep their span, and whitelisted values stay readable (done).
- **Nested structures** (JSON/YAML/CSV) → MVP treats as text; Phase 3 adds structure-aware passes so keys aren't mangled and only values are swapped.
- **Very large inputs** → run detection in a Web Worker, chunk by lines with overlap windows, stream results; cap localStorage and prompt for bridge-file export instead.
- **Ambiguous low-confidence hits** (generic phone/hash) → surfaced as *suggestions* in the audit panel rather than auto-applied above the confidence floor.
