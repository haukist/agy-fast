# Security Policy

## Supported Versions

Security fixes are applied to the latest release and the `main` branch:

| Version | Supported |
| :--- | :---: |
| `main` / latest `0.3.x` | :white_check_mark: |
| `< 0.3.0` | :x: |

## Security Model

`agy-fast` is designed to be auditable and minimally privileged:

- **Zero runtime dependencies** — pre-built, unminified single-file ESM bundles in `dist/`.
- **100% local execution** — the MCP server runs over local Stdio (`node dist/mcp-server.mjs`) and never sends source code, transcripts, or prompts to any third-party endpoint.
- **Workspace boundary enforcement** — by default (`--workspace-boundary auto`), file-access and edit paths are validated against physical realpaths (resolving symlinks and dangling symlinks against physical parent directories, and rejecting disallowed UNC/device paths before filesystem syscalls).
  - When the MCP host reports `roots/list` or static roots are configured via `AGY_FAST_ALLOWED_ROOTS` / `--allowed-roots`, both `cwd` and all target paths are strictly confined to those roots (intersected when both are present).
  - On hosts without `roots/list` and without `AGY_FAST_ALLOWED_ROOTS`, `auto` mode only confines target paths relative to the call's `cwd` (it does **not** restrict an explicit absolute `cwd` argument). For strict fail-closed enforcement on such hosts, configure `AGY_FAST_ALLOWED_ROOTS` (or `--allowed-roots`) together with `--workspace-boundary strict`.
  - **Shell execution & TOCTOU limitations**: `run_checks` and `apply_edits.verify` execute shell commands; boundary checks restrict their `cwd`, not arbitrary paths referenced inside shell commands (OS sandboxing is required for full shell isolation). To separate file edits from shell execution entirely, pass `--disable-verify` (`AGY_FAST_DISABLE_VERIFY=1`) and omit `run_checks` via `--tools batch_search,quick_outline,read_slices,apply_edits`. As with any userspace path validator, check-then-use (TOCTOU) races remain possible if another process concurrently mutates symlinks.
- **Read-only Git allowlist** — `batch_search` strictly restricts `git` queries to an allowlist of read-only subcommands and blocks flag injection (`-c`, `--git-dir`, `--ext-diff`, `--no-index` / `--no-ind*`, etc.) as well as external/parent-traversal path arguments under workspace boundaries.
- **Project-scoped plugins (`--project`)**: `.agents/plugins/agy-fast` is owned by the workspace repository; only enable project-scoped plugins in trusted repositories.
- **Policy-compliant** — does not intercept, bypass, or modify Antigravity's native permissions, checkpoints, or safety gates.
- **Opt-in auto-updater** — disabled by default (`off`) so no background network calls or unverified remote code execution happen unless explicitly enabled (`config --auto-update notify|auto` or `AGY_FAST_AUTO_UPDATE=auto`). Strictly validates and reconstructs canonical `https://github.com/<owner>/<repo>` URLs (unless `AGY_FAST_ALLOW_CUSTOM_REPO=1` is set), isolates `git ls-remote` in an empty temp directory, stages updates in an isolated temp directory, and runs an MCP smoke test before atomic swap.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:

- https://github.com/INK-Q/agy-fast/security/advisories/new

Include reproduction steps, affected file paths or commit SHA, and potential impact. You can expect an initial acknowledgment within 72 hours and a coordinated disclosure once a fix is verified and released.
