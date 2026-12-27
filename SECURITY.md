# Security Policy

## Supported Versions

Security fixes are applied to the latest release and the `main` branch:

| Version | Supported |
| :--- | :---: |
| `main` / latest `0.4.x` | :white_check_mark: |
| `< 0.4.0` | :x: |

## Security Model

`agy-fast` is designed to be auditable, reproducible, and minimally privileged:

- **Zero runtime dependencies** — pre-built, unminified single-file ESM bundles in `dist/` (`package.json` has zero `dependencies`, eliminating transitive `node_modules` supply-chain risk).
- **100% local execution** — the MCP server runs over local Stdio (`node dist/mcp-server.mjs`) and never sends source code, transcripts, or prompts to any third-party endpoint.
- **Workspace boundary enforcement & `.git` guard** — by default (`--workspace-boundary auto`), file-access and edit paths are validated against physical realpaths (resolving symlinks and dangling symlinks against physical parent directories, rejecting disallowed UNC/device paths before filesystem syscalls, and blocking `.git` internal metadata writes).
  - When the MCP host reports `roots/list` or static roots are configured via `AGY_FAST_ALLOWED_ROOTS` / `--allowed-roots`, both `cwd` and all target paths are strictly confined to those roots (intersected when both are present).
  - On hosts without `roots/list` and without `AGY_FAST_ALLOWED_ROOTS`, `auto` mode confines target paths relative to the call's `cwd` (`apply_edits` also refuses writes and `verify.cwd` targets outside `cwd` unless `AGY_FAST_ALLOW_OUTSIDE_CWD=1` is set; it does **not** restrict an explicit absolute `cwd` argument). For strict fail-closed enforcement on such hosts, configure `AGY_FAST_ALLOWED_ROOTS` (or `--allowed-roots`) together with `--workspace-boundary strict`.
  - **Shell execution & TOCTOU limitations**: `run_checks` and `apply_edits.verify` execute shell commands; boundary checks restrict their `cwd`, not arbitrary paths referenced inside shell commands (OS sandboxing is required for full shell isolation). To separate file edits from shell execution entirely, pass `--disable-verify` (`AGY_FAST_DISABLE_VERIFY=1`) and omit `run_checks` via `--tools batch_search,quick_outline,read_slices,apply_edits` (or use `--tools batch_search,quick_outline,read_slices` for a strictly read-only MCP process). As with any userspace path validator, check-then-use (TOCTOU) races remain possible if another process concurrently mutates symlinks. `rules/AGENTS.md` also prohibits write tools in read-only Plan Mode.
- **Read-only Git allowlist** — `batch_search` strictly restricts `git` queries to an allowlist of read-only subcommands and blocks flag injection (`-c`, `--git-dir`, `--ext-diff`, `--no-index` / `--no-ind*`, etc.) as well as external/parent-traversal path arguments under workspace boundaries.
- **Project-scoped plugins (`--project`)**: `.agents/plugins/agy-fast` is owned by the workspace repository; only enable project-scoped plugins in trusted repositories.
- **Policy-compliant** — does not intercept, bypass, or modify Antigravity's native permissions, checkpoints, or safety gates.
- **Opt-in auto-updater with anti-tag-hijacking & SHA-256 verification** — disabled by default (`off`) so no background network calls or unverified remote code execution happen unless explicitly enabled (`config --auto-update notify|auto` or `AGY_FAST_AUTO_UPDATE=auto`). Strictly validates and reconstructs canonical `https://github.com/<owner>/<repo>` URLs (unless `AGY_FAST_ALLOW_CUSTOM_REPO=1` is set), isolates `git ls-remote` in an empty temp directory, pins observed release tag → commit SHAs (`knownTagCommits`) to hard-refuse force re-tagged / hijacked tags, verifies cloned `HEAD` matches the peeled commit SHA, verifies GitHub Release `SHA256SUMS.txt` digests (strictly required when `AGY_FAST_REQUIRE_CHECKSUMS=1`), stages updates in an isolated temp directory, and runs an MCP smoke test before atomic swap.
- **Immutable release pipeline & build provenance** — GitHub Actions workflows pin third-party actions to full 40-char commit SHAs, and releases can publish `SHA256SUMS.txt` plus SLSA build provenance attestations (`actions/attest-build-provenance`).

## 2-Minute Independent Supply-Chain Audit

Any developer can independently verify `agy-fast` locally without trusting pre-built binaries:

1. **Confirm zero runtime dependencies**: Inspect `package.json` — only 3 build-time `devDependencies` (`esbuild`, `typescript`, `@types/node`), zero `dependencies`.
2. **Verify reproducible bundles (`dist/` == `src/`)**:
   ```bash
   git clone --branch main --depth 1 https://github.com/haukist/agy-fast.git
   cd agy-fast && npm ci && npm run build && git diff --exit-code -- dist/
   ```
   Exit code `0` proves every line of `dist/*.mjs` matches the readable TypeScript source byte-for-byte.
3. **Audit outbound network & process sinks**:
   ```bash
   rg "fetch\(|https?://|http\.request|net\.connect|child_process" src/
   ```
   Confirm the only outbound network calls are optional GitHub Release checks inside `src/utils/updater-core.ts`.
4. **Verify Release checksums & SLSA provenance attestation** *(when published on a release)*:
   ```bash
   # Linux (filter the 3 leading '#' metadata comment lines for --strict cleanliness)
   grep -v '^#' SHA256SUMS.txt | sha256sum -c -
   # macOS
   grep -v '^#' SHA256SUMS.txt | shasum -a 256 -c -
   gh attestation verify dist/mcp-server.mjs --repo haukist/agy-fast
   ```
5. **Lock down runtime surface (optional)**:
   - **Air-gapped / 0 network**: default (`off`), or explicitly `node ~/.gemini/config/plugins/agy-fast/scripts/install.mjs config --auto-update off`
   - **Strict checksum enforcement on updates**: `AGY_FAST_REQUIRE_CHECKSUMS=1`
   - **Strict workspace boundary**: `--workspace-boundary strict --allowed-roots /path/to/workspace`
   - **No inline shell verification**: `--disable-verify` (or `AGY_FAST_DISABLE_VERIFY=1`)
   - **Read-only MCP**: `node ~/.gemini/config/plugins/agy-fast/scripts/install.mjs config --profile readonly` or `config --tools batch_search,quick_outline,read_slices` (persisted across updates; or `AGY_FAST_TOOLS`)
   - **Pinned install**: clone a specific tag or commit (`git checkout <tag-or-sha> && ./install.sh`) instead of tracking `main`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:

- https://github.com/INK-Q/agy-fast/security/advisories/new

Include reproduction steps, affected file paths or commit SHA, and potential impact. You can expect an initial acknowledgment within 72 hours and a coordinated disclosure once a fix is verified and released.
