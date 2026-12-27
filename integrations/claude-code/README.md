# Cloakroom × Claude Code

Wire the `cloak` CLI into Claude Code so real secrets never enter the model's context.
Full explanation and trade-offs: [`../../docs/CLAUDE-CODE.md`](../../docs/CLAUDE-CODE.md).

## What's here

- `settings.guard.json` — **guard profile** (recommended). Blocks reading a
  secret-laden file into context (`PreToolUse` on Read) and withholds
  Bash/PowerShell/Grep/MCP-tool output that carries secrets (`PostToolUse`). Robust; no decoy-reasoning, no env needed;
  already-sanitized (decoy) text passes through. `Read` handles UTF-8 and UTF-16 text, and
  denies PDFs (extract the text first) and files that cannot be read as text, though not
  images for being binary.
- `settings.transparent.json` — **transparent profile**. `PostToolUse` sanitizes
  `Read`/`Bash`/`PowerShell`/`Grep`/MCP-tool output into decoys before the model sees it; `PreToolUse`
  restores real values before a `Write`/`Edit` hits disk (some writes ask for approval
  first), and parallel hooks take turns on the session bridge. The "magic" mode — see the
  doc for its sharp edges (needs `$CLOAK_SESSION_BRIDGE` + `$CLOAK_PASS`; scope away
  from source edits).
- `commands/cloak-sanitize.md` — a `/cloak-sanitize` slash command for the
  explicit, on-request "clean this file for me" flow.

Both profiles also have:

- a `PreToolUse` entry on `Bash|PowerShell` (`cloak hook command`), so a failing
  Bash command reports its exit code as output and that output is checked
  (PowerShell commands run as written);
- a `PostToolUseFailure` entry, which warns the model when unchecked error text
  reaches it;
- `TaskOutput|BashOutput` on the `PostToolUse` matcher, for background output;
- one `permissions` allow rule for the appended exit-code `echo`.

See [failing commands](../../docs/CLAUDE-CODE.md#failing-commands) for what is
and isn't covered.

## Install

```bash
# from the repo root
npm run build:cli && npm link      # puts `cloak` on PATH

# copy the "hooks" block AND the "permissions" rule from ONE profile into your settings:
#   .claude/settings.json        (this project only)
#   ~/.claude/settings.json      (all projects)

# slash command:
mkdir -p .claude/commands && cp integrations/claude-code/commands/cloak-sanitize.md .claude/commands/
```

Use the **guard** profile or the **transparent** profile, not both — the guard would
deny the reads the sanitizer wants to transform.

If you don't want `cloak` on PATH, replace `"command": "cloak hook guard"` with the
absolute path, e.g. `"node /abs/path/cloakroom/dist-cli/cloak.mjs hook guard"`.
