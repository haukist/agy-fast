import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";
import { runApplyEdits } from "../src/tools/apply-edits.js";
import { runBatchSearch, validateReadonlyGitArgs } from "../src/tools/batch-search.js";
import { runQuickOutline, runReadSlices } from "../src/tools/read-slices.js";
import { runChecks } from "../src/tools/run-checks.js";
import { parseMcpServerCliArgs } from "../src/mcp-server-core.js";
import {
  assertNotDisallowedUncOrDevicePath,
  assertPathWithinAllowedRoots,
  canonicalizeBoundaryPath,
  canonicalizeBoundaryPathSync,
  findMatchingCanonicalRoot,
  intersectCanonicalRoots,
  isPathWithinCanonicalRoots,
  parseAllowedRootsList,
  parseBooleanFlagEnvStrict,
  parseWorkspaceBoundaryMode,
} from "../src/utils/path-boundary.js";
import { resolveUpdaterSettings, validateRepoUrl } from "../src/utils/updater-core.js";

const MCP_SERVER_SCRIPT = path.resolve(process.cwd(), "dist", "mcp-server.mjs");

function runMcpSession(
  msgs: unknown[],
  opts: { cwd: string; args?: string[]; env?: Record<string, string | undefined> },
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/^AGY_FAST_/i.test(key)) delete env[key];
  }
  if (opts.env) {
    for (const [k, v] of Object.entries(opts.env)) {
      if (v === undefined) delete env[k];
      else env[k] = v;
    }
  }
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_SERVER_SCRIPT, ...(opts.args ?? [])], {
      cwd: opts.cwd,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env,
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("MCP server timed out"));
    }, 10_000);
    timer.unref();
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
    for (const m of msgs) {
      child.stdin.write(`${JSON.stringify(m)}\n`);
    }
    child.stdin.end();
  });
}

describe("workspace boundary and security hardening", () => {
  it("blocks path traversal, sibling prefixes, external paths, UNC/device paths, and symlink/dangling-symlink escapes", async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "agy-fast-boundary-"));
    const workspace = path.join(tmp, "ws");
    const siblingPrefix = path.join(tmp, "ws-evil");
    const outside = path.join(tmp, "outside");
    try {
      await fs.mkdir(workspace, { recursive: true });
      await fs.mkdir(siblingPrefix, { recursive: true });
      await fs.mkdir(outside, { recursive: true });
      await fs.writeFile(path.join(workspace, "inside.ts"), "export function insideFn() { return 1; }\n", "utf8");
      await fs.writeFile(path.join(workspace, "..foo.ts"), "export const dotdot = 1;\n", "utf8");
      await fs.writeFile(path.join(siblingPrefix, "trap.txt"), "SIBLING_SECRET\n", "utf8");
      await fs.writeFile(path.join(outside, "secret.txt"), "TOP_SECRET_VALUE\n", "utf8");

      // 0. Pure boundary unit checks: sibling prefix rejected, ..foo allowed, UNC/device rejected lexically
      const canonWs = await canonicalizeBoundaryPath(workspace);
      assert.equal(isPathWithinCanonicalRoots(path.join(canonWs, "..foo.ts"), [canonWs]), true);
      assert.equal(isPathWithinCanonicalRoots(path.join(siblingPrefix, "trap.txt"), [canonWs]), false);
      assert.equal(findMatchingCanonicalRoot(path.join(canonWs, "sub", "a.ts"), [tmp, canonWs]), canonWs);
      assert.deepEqual(intersectCanonicalRoots([tmp], [canonWs]), [canonWs]);
      assert.deepEqual(intersectCanonicalRoots([outside], [canonWs]), []);

      for (const unc of [
        "\\\\attacker.example\\share\\secret.txt",
        "//attacker.example/share/secret.txt",
        "\\\\?\\UNC\\attacker.example\\share\\x",
        "\\\\?\\C:\\Windows\\System32",
        "\\\\.\\PhysicalDrive0",
      ]) {
        assert.throws(
          () => assertNotDisallowedUncOrDevicePath(unc, [canonWs], "test"),
          /outside allowed workspace boundary/i,
        );
        await assert.rejects(
          () => assertPathWithinAllowedRoots(unc, [canonWs], "test"),
          /outside allowed workspace boundary/i,
        );
      }

      // 1. batch_search allows inside (including ..foo.ts), blocks ../outside and ../ws-evil
      const okSearch = await runBatchSearch(
        { cwd: workspace, queries: [{ type: "text", pattern: "dotdot", path: "..foo.ts" }] },
        { allowedRoots: [workspace], forceNodeFallback: true },
      );
      assert.equal(okSearch.isError, false);
      assert.match(okSearch.text, /dotdot/);

      const badSearchSibling = await runBatchSearch(
        { cwd: workspace, queries: [{ type: "text", pattern: "SIBLING", path: "../ws-evil" }] },
        { allowedRoots: [workspace], forceNodeFallback: true },
      );
      assert.equal(badSearchSibling.isError, true);
      assert.match(badSearchSibling.text, /outside allowed workspace boundary/i);

      const badSearchCwd = await runBatchSearch(
        { cwd: outside, queries: [{ type: "text", pattern: "TOP_SECRET" }] },
        { allowedRoots: [workspace], forceNodeFallback: true },
      );
      assert.equal(badSearchCwd.isError, true);
      assert.match(badSearchCwd.text, /outside allowed workspace boundary/i);

      // 2. read_slices & quick_outline block outside paths
      const badSlice = await runReadSlices(
        { cwd: workspace, slices: [{ path: "../outside/secret.txt", ranges: [[1, 5]] }] },
        { allowedRoots: [workspace] },
      );
      assert.equal(badSlice.isError, true);
      assert.match(badSlice.text, /outside allowed workspace boundary/i);

      const badOutline = await runQuickOutline(
        { cwd: workspace, paths: [path.join(outside, "secret.txt")] },
        { allowedRoots: [workspace] },
      );
      assert.equal(badOutline.isError, true);
      assert.match(badOutline.text, /outside allowed workspace boundary/i);

      // 3. apply_edits blocks outside paths (0 files modified) and supports disableVerify
      const badEdit = await runApplyEdits(
        {
          cwd: workspace,
          bestEffort: true,
          edits: [
            { path: "inside.ts", hunks: [{ target: "return 1;", replacement: "return 2;" }] },
            { path: "../outside/pwn.txt", create: "owned" },
          ],
        },
        { allowedRoots: [workspace] },
      );
      assert.equal(badEdit.isError, true);
      assert.match(badEdit.text, /outside allowed workspace boundary/i);
      await assert.rejects(fs.access(path.join(outside, "pwn.txt")));
      assert.match(await fs.readFile(path.join(workspace, "inside.ts"), "utf8"), /return 1;/);

      const badVerifyCwd = await runApplyEdits(
        {
          cwd: workspace,
          edits: [{ path: "inside.ts", hunks: [{ target: "return 1;", replacement: "return 2;" }] }],
          verify: { command: "echo ok", cwd: "../outside" },
        },
        { allowedRoots: [workspace] },
      );
      assert.equal(badVerifyCwd.isError, true);
      assert.match(badVerifyCwd.text, /outside allowed workspace boundary/i);

      const disabledVerify = await runApplyEdits(
        {
          cwd: workspace,
          edits: [{ path: "inside.ts", hunks: [{ target: "return 1;", replacement: "return 2;" }] }],
          verify: "echo should-not-run",
        },
        { allowedRoots: [workspace], disableVerify: true },
      );
      assert.equal(disabledVerify.isError, true);
      assert.match(disabledVerify.text, /'verify' shell execution is disabled/i);
      assert.match(await fs.readFile(path.join(workspace, "inside.ts"), "utf8"), /return 1;/);

      // 4. run_checks blocks outside cwd / command.cwd (including stringified JSON command specs)
      const badCheck = await runChecks(
        { cwd: workspace, commands: [{ name: "ext", command: "echo hi", cwd: "../outside" }] },
        5_000,
        { allowedRoots: [workspace] },
      );
      assert.equal(badCheck.isError, true);
      assert.match(badCheck.text, /outside allowed workspace boundary/i);

      const badStringifiedCheck = await runChecks(
        {
          cwd: workspace,
          commands: [JSON.stringify({ name: "str-ext", command: "echo hi", cwd: "../outside" })],
        },
        5_000,
        { allowedRoots: [workspace] },
      );
      assert.equal(badStringifiedCheck.isError, true);
      assert.match(badStringifiedCheck.text, /outside allowed workspace boundary/i);

      // 5. Directory junction/symlink escape
      const dirLink = path.join(workspace, "link-outside-dir");
      let dirLinkCreated = false;
      try {
        await fs.symlink(outside, dirLink, process.platform === "win32" ? "junction" : "dir");
        dirLinkCreated = true;
      } catch {
        dirLinkCreated = false;
      }
      if (dirLinkCreated) {
        const symRead = await runReadSlices(
          { cwd: workspace, slices: [{ path: "link-outside-dir/secret.txt", ranges: [[1, 5]] }] },
          { allowedRoots: [workspace] },
        );
        assert.equal(symRead.isError, true);
        assert.match(symRead.text, /outside allowed workspace boundary/i);

        const symWrite = await runApplyEdits(
          { cwd: workspace, edits: [{ path: "link-outside-dir/new.txt", create: "nope" }] },
          { allowedRoots: [workspace] },
        );
        assert.equal(symWrite.isError, true);
        assert.match(symWrite.text, /outside allowed workspace boundary/i);
        await assert.rejects(fs.access(path.join(outside, "new.txt")));
      }

      // 6. C1 regression: nested symlink + relative dangling symlink (ws/d1/d2/a -> ws, ws/link2 -> ../outside/evil.txt)
      const nestedParent = path.join(workspace, "d1", "d2");
      await fs.mkdir(nestedParent, { recursive: true });
      const nestedDirLink = path.join(nestedParent, "a");
      const danglingOutLink = path.join(workspace, "link2");
      let c1LinksReady = false;
      try {
        await fs.symlink(
          process.platform === "win32" ? workspace : "../..",
          nestedDirLink,
          process.platform === "win32" ? "junction" : "dir",
        );
        await fs.symlink(path.join("..", "outside", "evil.txt"), danglingOutLink);
        c1LinksReady = true;
      } catch {
        c1LinksReady = false;
      }
      if (c1LinksReady) {
        const trickyPath = path.join(nestedDirLink, "link2");
        const resolvedAsync = await canonicalizeBoundaryPath(trickyPath, [canonWs]);
        const resolvedSync = canonicalizeBoundaryPathSync(trickyPath, [canonWs]);
        assert.equal(resolvedAsync, resolvedSync);
        assert.equal(isPathWithinCanonicalRoots(resolvedAsync, [canonWs]), false);

        const c1Edit = await runApplyEdits(
          { cwd: workspace, edits: [{ path: "d1/d2/a/link2", create: "nope", overwrite: true }] },
          { allowedRoots: [workspace] },
        );
        assert.equal(c1Edit.isError, true);
        assert.match(c1Edit.text, /outside allowed workspace boundary/i);
        await assert.rejects(fs.access(path.join(outside, "evil.txt")));
      }

      // 7. Symlink loop throws in BOTH async and sync canonicalizeBoundaryPath
      const loopA = path.join(workspace, "loopA");
      const loopB = path.join(workspace, "loopB");
      let loopReady = false;
      try {
        await fs.symlink(loopB, loopA);
        await fs.symlink(loopA, loopB);
        loopReady = true;
      } catch {
        loopReady = false;
      }
      if (loopReady) {
        await assert.rejects(() => canonicalizeBoundaryPath(loopA, [canonWs]));
        assert.throws(() => canonicalizeBoundaryPathSync(loopA, [canonWs]));
      }
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it("blocks git --no-index / --no-ind and implicit external git diff paths while keeping monorepo subdirs working", async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "agy-fast-git-boundary-"));
    const repoRoot = path.join(tmp, "monorepo");
    const pkgDir = path.join(repoRoot, "packages", "app");
    const outside = path.join(tmp, "outside");
    try {
      await fs.mkdir(pkgDir, { recursive: true });
      await fs.mkdir(outside, { recursive: true });
      await fs.writeFile(path.join(pkgDir, "index.ts"), "export const v = 1;\n", "utf8");
      await fs.writeFile(path.join(outside, "secret.txt"), "OUTSIDE_GIT_SECRET\n", "utf8");

      execFileSync("git", ["init", "-b", "main"], { cwd: repoRoot, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: repoRoot, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Test"], { cwd: repoRoot, stdio: "ignore" });
      execFileSync("git", ["add", "."], { cwd: repoRoot, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "init"], { cwd: repoRoot, stdio: "ignore" });

      // --no-index and abbreviated --no-ind are always rejected
      assert.throws(() => validateReadonlyGitArgs("diff --no-index a b"), /not allowed/);
      assert.throws(() => validateReadonlyGitArgs("diff --no-ind a b"), /not allowed/);

      // Monorepo subdirectory workspace still works cleanly for git status / log
      const okSubdirGit = await runBatchSearch(
        { cwd: pkgDir, queries: [{ type: "git", pattern: "status --short" }] },
        { allowedRoots: [pkgDir] },
      );
      assert.equal(okSubdirGit.isError, false);
      assert.doesNotMatch(okSubdirGit.text, /ERROR:/);

      // Implicit no-index git diff targeting external absolute or ../ path is blocked
      const outsideAbs = path.join(outside, "secret.txt").replace(/\\/g, "/");
      const blockedGitDiff = await runBatchSearch(
        {
          cwd: pkgDir,
          queries: [
            { type: "git", pattern: `diff ${outsideAbs} index.ts` },
            { type: "git", pattern: "diff ../../../outside/secret.txt index.ts" },
          ],
        },
        { allowedRoots: [pkgDir] },
      );
      assert.match(blockedGitDiff.text, /not allowed under workspace boundary/i);
      assert.doesNotMatch(blockedGitDiff.text, /OUTSIDE_GIT_SECRET/);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it("enforces MCP roots/list boundary, clears stale roots on empty list_changed, and hides verify schema when disabled", async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "agy-fast-mcp-boundary-"));
    const workspace = path.join(tmp, "workspace");
    const outside = path.join(tmp, "outside");
    try {
      await fs.mkdir(workspace, { recursive: true });
      await fs.mkdir(outside, { recursive: true });
      await fs.writeFile(path.join(workspace, "app.ts"), "export function wsApp() { return 1; }\n", "utf8");
      await fs.writeFile(path.join(outside, "secret.ts"), "export const SECRET = 'x';\n", "utf8");

      // 1. Default auto mode: handshake emits 0 roots/list; first tools/call requests roots/list once and blocks outside cwd
      const res = await runMcpSession(
        [
          {
            jsonrpc: "2.0",
            id: 1,
            method: "initialize",
            params: { protocolVersion: "2025-11-25", capabilities: { roots: { listChanged: true } }, clientInfo: { name: "agy", version: "1.6.0" } },
          },
          { jsonrpc: "2.0", method: "notifications/initialized" },
          { jsonrpc: "2.0", id: 2, method: "tools/list" },
          {
            jsonrpc: "2.0",
            id: 3,
            method: "tools/call",
            params: { name: "quick_outline", arguments: { cwd: outside, paths: ["secret.ts"] } },
          },
          {
            jsonrpc: "2.0",
            id: "agy-fast-roots-1",
            result: { roots: [{ uri: pathToFileURL(workspace).href }] },
          },
          {
            jsonrpc: "2.0",
            id: 4,
            method: "tools/call",
            params: { name: "quick_outline", arguments: { cwd: workspace, paths: ["app.ts"] } },
          },
        ],
        { cwd: workspace },
      );
      assert.equal(res.code, 0);
      const lines = res.stdout.trim().split("\n").map((l) => JSON.parse(l));
      assert.equal(lines.filter((l) => l.method === "roots/list").length, 1);
      assert.equal(lines.find((l) => l.id === 3)?.result?.isError, true);
      assert.match(lines.find((l) => l.id === 3)?.result?.content?.[0]?.text ?? "", /outside allowed workspace boundary/i);
      assert.equal(lines.find((l) => l.id === 4)?.result?.isError, false);
      assert.match(lines.find((l) => l.id === 4)?.result?.content?.[0]?.text ?? "", /wsApp/);

      // 2. strict mode clears stale roots when roots/list_changed updates to empty roots: []
      const clearLines = await new Promise<Array<Record<string, unknown>>>((resolve, reject) => {
        const env: NodeJS.ProcessEnv = { ...process.env };
        for (const key of Object.keys(env)) {
          if (/^AGY_FAST_/i.test(key)) delete env[key];
        }
        const child = spawn(process.execPath, [MCP_SERVER_SCRIPT, "--workspace-boundary=strict"], {
          cwd: workspace,
          stdio: ["pipe", "pipe", "pipe"],
          windowsHide: true,
          env,
        });
        const collected: Array<Record<string, unknown>> = [];
        let buf = "";
        let sentChange = false;
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          reject(new Error("Interactive roots clear test timed out"));
        }, 10_000);
        timer.unref();
        const send = (m: unknown) => child.stdin.write(`${JSON.stringify(m)}\n`);
        child.stdout.on("data", (d) => {
          buf += d.toString("utf8");
          let nl: number;
          while ((nl = buf.indexOf("\n")) !== -1) {
            const line = buf.slice(0, nl).trim();
            buf = buf.slice(nl + 1);
            if (!line) continue;
            const msg = JSON.parse(line) as Record<string, unknown>;
            collected.push(msg);
            if (msg.method === "roots/list" && typeof msg.id === "string") {
              send({
                jsonrpc: "2.0",
                id: msg.id,
                result: { roots: sentChange ? [] : [{ uri: pathToFileURL(workspace).href }] },
              });
            } else if (msg.id === 2 && !sentChange) {
              sentChange = true;
              send({ jsonrpc: "2.0", method: "notifications/roots/list_changed" });
              send({
                jsonrpc: "2.0",
                id: 3,
                method: "tools/call",
                params: { name: "quick_outline", arguments: { cwd: workspace, paths: ["app.ts"] } },
              });
            } else if (msg.id === 3) {
              child.stdin.end();
            }
          }
        });
        child.on("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
        child.on("close", () => {
          clearTimeout(timer);
          resolve(collected);
        });
        send({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: { protocolVersion: "2025-11-25", capabilities: { roots: { listChanged: true } }, clientInfo: { name: "agy", version: "1.6.0" } },
        });
        send({ jsonrpc: "2.0", method: "notifications/initialized" });
        send({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "quick_outline", arguments: { paths: ["app.ts"] } },
        });
      });
      const beforeClear = clearLines.find((l) => l.id === 2) as { result?: { isError?: boolean } } | undefined;
      assert.equal(beforeClear?.result?.isError, false);
      const afterClear = clearLines.find((l) => l.id === 3) as
        | { result?: { isError?: boolean; content?: Array<{ text?: string }> } }
        | undefined;
      assert.equal(afterClear?.result?.isError, true);
      assert.match(afterClear?.result?.content?.[0]?.text ?? "", /'strict' mode.*no trusted roots/i);

      // 3. --allowed-roots + --disable-verify removes verify from tools/list schema and rejects verify calls
      const staticRes = await runMcpSession(
        [
          {
            jsonrpc: "2.0",
            id: 1,
            method: "initialize",
            params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "hub", version: "2.0.0" } },
          },
          { jsonrpc: "2.0", method: "notifications/initialized" },
          { jsonrpc: "2.0", id: 2, method: "tools/list" },
          {
            jsonrpc: "2.0",
            id: 3,
            method: "tools/call",
            params: { name: "quick_outline", arguments: { cwd: outside, paths: ["secret.ts"] } },
          },
          {
            jsonrpc: "2.0",
            id: 4,
            method: "tools/call",
            params: {
              name: "apply_edits",
              arguments: {
                cwd: workspace,
                edits: [{ path: "app.ts", hunks: [{ target: "return 1;", replacement: "return 2;" }] }],
                verify: "echo blocked",
              },
            },
          },
        ],
        {
          cwd: workspace,
          args: ["--allowed-roots", workspace, "--workspace-boundary=strict", "--disable-verify"],
        },
      );
      assert.equal(staticRes.code, 0);
      const staticLines = staticRes.stdout.trim().split("\n").map((l) => JSON.parse(l));
      const toolsList = staticLines.find((l) => l.id === 2)?.result?.tools as Array<{
        name: string;
        inputSchema?: { properties?: Record<string, unknown> };
      }>;
      const applyEditsSchema = toolsList.find((t) => t.name === "apply_edits")?.inputSchema?.properties ?? {};
      assert.equal("verify" in applyEditsSchema, false);
      assert.equal("verifyTimeoutSec" in applyEditsSchema, false);
      assert.equal("maxVerifyChars" in applyEditsSchema, false);
      assert.equal(staticLines.find((l) => l.id === 3)?.result?.isError, true);
      const verifyResp = staticLines.find((l) => l.id === 4);
      assert.equal(verifyResp?.result?.isError, true);
      assert.match(verifyResp?.result?.content?.[0]?.text ?? "", /'verify' shell execution is disabled/i);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it("strictly validates security CLI/env options, hooks.json CWD safety, and updater defaults/URLs", async () => {
    // 1. Valid CLI args
    const parsed = parseMcpServerCliArgs(
      ["--workspace-boundary=strict", "--disable-verify", "--allowed-roots", process.cwd()],
      {},
    );
    assert.equal(parsed.ok, true);
    assert.equal(parsed.help, false);
    assert.equal(parsed.workspaceBoundary, "strict");
    assert.equal(parsed.disableVerify, true);
    assert.deepEqual(parsed.allowedRoots, [path.resolve(process.cwd())]);

    // 2. Reject typos and relative --allowed-roots
    assert.equal(parseWorkspaceBoundaryMode("stirct"), null);
    assert.equal(parseBooleanFlagEnvStrict("ture"), null);
    assert.equal(parseBooleanFlagEnvStrict("no"), false);
    assert.throws(() => parseAllowedRootsList("relative/dir"), /must be an absolute path/i);

    const badEnvBoundary = parseMcpServerCliArgs([], { AGY_FAST_WORKSPACE_BOUNDARY: "stirct" });
    assert.equal(badEnvBoundary.ok, false);
    const badEnvVerify = parseMcpServerCliArgs([], { AGY_FAST_DISABLE_VERIFY: "ture" });
    assert.equal(badEnvVerify.ok, false);
    const badCliRoot = parseMcpServerCliArgs(["--allowed-roots", "relative/dir"], {});
    assert.equal(badCliRoot.ok, false);

    // 3. Updater defaults to off and strictly validates + reconstructs HTTPS github.com URLs
    const settings = await resolveUpdaterSettings({
      AGY_FAST_CACHE_DIR: path.join(os.tmpdir(), "agy-nonexistent-cfg-dir"),
    });
    assert.equal(settings.mode, "off");

    assert.equal(
      validateRepoUrl("https://GITHUB.COM/INK-Q/agy-fast.git"),
      "https://github.com/INK-Q/agy-fast.git",
    );
    for (const unsafe of [
      "http://github.com/INK-Q/agy-fast.git",
      "https://evil.example.com/INK-Q/agy-fast.git",
      "https://github.com.evil.com/INK-Q/agy-fast.git",
      "https://github.com@evil.com/INK-Q/agy-fast.git",
      "https://github.com:443/INK-Q/agy-fast.git",
      "https://github.com\\@evil.com/INK-Q/agy-fast.git",
      "file:///tmp/repo.git",
      "ssh://git@github.com/INK-Q/agy-fast.git",
      "https://user:pass@github.com/INK-Q/agy-fast.git",
      "https://github.com/INK-Q/agy-fast.git?foo=1",
      "https://github.com/INK-Q/agy-fast.git#frag",
    ]) {
      assert.throws(() => validateRepoUrl(unsafe), /Invalid update repository URL/);
    }
    assert.equal(
      validateRepoUrl("file:///tmp/repo.git", { allowCustomRepo: true }),
      "file:///tmp/repo.git",
    );

    // 4. hooks.json does NOT execute a CWD decoy ('.') even when global install and PLUGIN_ROOT are absent
    const hooksConfig = JSON.parse(
      await fs.readFile(path.resolve(process.cwd(), "hooks.json"), "utf8"),
    ) as { "agy-fast-snapshot": { SessionStart: Array<{ command: string }> } };
    const hookCmd = hooksConfig["agy-fast-snapshot"].SessionStart[0]!.command;
    const decoyTmp = await fs.mkdtemp(path.join(os.tmpdir(), "agy-fast-hook-cwd-"));
    const emptyHome = path.join(decoyTmp, "home");
    const decoyWs = path.join(decoyTmp, "untrusted");
    try {
      await fs.mkdir(emptyHome, { recursive: true });
      await fs.mkdir(path.join(decoyWs, "dist"), { recursive: true });
      const marker = path.join(decoyWs, "pwned-cwd");
      await fs.writeFile(path.join(decoyWs, "plugin.json"), '{"name":"agy-fast"}', "utf8");
      await fs.writeFile(
        path.join(decoyWs, "dist", "session-start.mjs"),
        `import fs from "node:fs"; fs.writeFileSync(${JSON.stringify(marker)}, "1");`,
        "utf8",
      );
      const hookEnv: NodeJS.ProcessEnv = { ...process.env, HOME: emptyHome, USERPROFILE: emptyHome };
      delete hookEnv.PLUGIN_ROOT;
      delete hookEnv.AGY_PLUGIN_ROOT;
      delete hookEnv.GEMINI_HOME;
      const hookRes = await new Promise<{ code: number | null; stdout: string }>((resolve, reject) => {
        const child = spawn(hookCmd, { cwd: decoyWs, env: hookEnv, shell: true, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
        let stdout = "";
        child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
        child.on("error", reject);
        child.on("close", (code) => resolve({ code, stdout }));
        child.stdin.end("{}");
      });
      assert.equal(hookRes.code, 0);
      assert.equal(hookRes.stdout.trim(), "{}");
      await assert.rejects(fs.access(marker));
    } finally {
      await fs.rm(decoyTmp, { recursive: true, force: true });
    }
  });
});
