import fs, { promises as fsp } from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { expandHome } from "./fs-utils.js";

export type WorkspaceBoundaryMode = "auto" | "strict" | "off";

export interface BoundaryRuntimeOptions {
  /** Optional workspace boundary roots; when set, cwd and every target path must stay inside. */
  allowedRoots?: readonly string[];
}

export interface BoundaryTarget {
  path: string;
  label: string;
}

const MAX_SYMLINK_DEPTH = 32;

export function parseWorkspaceBoundaryMode(
  raw: unknown,
): WorkspaceBoundaryMode | null {
  if (typeof raw !== "string") return null;
  const norm = raw.trim().toLowerCase();
  if (norm === "auto" || norm === "strict" || norm === "off") {
    return norm;
  }
  return null;
}

/**
 * Strictly parses a boolean environment variable. Returns `null` for unrecognized
 * values so typos (e.g. `ture`) never silently fall back to an insecure default.
 */
export function parseBooleanFlagEnvStrict(raw: unknown): boolean | null {
  if (typeof raw !== "string") return null;
  const norm = raw.trim().toLowerCase();
  if (norm === "1" || norm === "true" || norm === "yes" || norm === "on") {
    return true;
  }
  if (norm === "0" || norm === "false" || norm === "no" || norm === "off") {
    return false;
  }
  return null;
}

export function isUncOrDevicePath(inputPath: string): boolean {
  const trimmed = inputPath.trim();
  return (
    trimmed.startsWith("\\\\") ||
    trimmed.startsWith("//") ||
    /^\\\\[?.]\\/.test(trimmed)
  );
}

function getUncSharePrefix(
  inputPath: string,
  platform: NodeJS.Platform = process.platform,
): string | null {
  const norm = inputPath.trim().replace(/\//g, "\\");
  const uncMatch = /^(?:\\\\\?\\UNC\\|\\\\)([^\\]+)\\([^\\]+)/i.exec(norm);
  if (!uncMatch) return null;
  const host = uncMatch[1]!;
  const share = uncMatch[2]!;
  return platform === "win32"
    ? `\\\\${host.toLowerCase()}\\${share.toLowerCase()}`
    : `\\\\${host}\\${share}`;
}

function isAbsoluteAllowedRootEntry(
  rawEntry: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (platform === "win32") {
    return /^(?:[A-Za-z]:[\\/]|\\\\[^\\?][^\\]*\\[^\\]+)/.test(rawEntry);
  }
  return path.posix.isAbsolute(rawEntry);
}

export function parseAllowedRootsList(
  raw: string | undefined,
  delimiter = path.delimiter,
  platform: NodeJS.Platform = process.platform,
): string[] {
  if (!raw || !raw.trim()) return [];
  const pathImpl = platform === "win32" ? path.win32 : path.posix;
  const seen = new Set<string>();
  const roots: string[] = [];
  for (const part of raw.split(delimiter)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const expanded = expandHome(trimmed);
    if (!isAbsoluteAllowedRootEntry(expanded, platform)) {
      throw new Error(
        `Allowed root must be an absolute path (got ${JSON.stringify(trimmed)}).`,
      );
    }
    const resolved = pathImpl.resolve(expanded);
    const key = normalizeCompareKey(resolved, platform);
    if (seen.has(key)) continue;
    seen.add(key);
    roots.push(resolved);
  }
  return roots;
}

export function normalizeCompareKey(
  p: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const pathImpl = platform === "win32" ? path.win32 : path.posix;
  const resolved = pathImpl.resolve(p);
  const root = pathImpl.parse(resolved).root;
  const trimmed =
    resolved.length > root.length
      ? resolved.replace(platform === "win32" ? /[\\/]+$/ : /\/+$/, "")
      : resolved;
  return platform === "win32" || platform === "darwin"
    ? trimmed.toLowerCase()
    : trimmed;
}

export function isPathWithinCanonicalRoots(
  canonicalTarget: string,
  canonicalRoots: readonly string[],
  platform: NodeJS.Platform = process.platform,
): boolean {
  const pathImpl = platform === "win32" ? path.win32 : path.posix;
  const normTarget = normalizeCompareKey(canonicalTarget, platform);
  for (const root of canonicalRoots) {
    const normRoot = normalizeCompareKey(root, platform);
    const rel = pathImpl.relative(normRoot, normTarget);
    if (
      rel === "" ||
      (rel !== ".." &&
        !rel.startsWith(`..${pathImpl.sep}`) &&
        !pathImpl.isAbsolute(rel))
    ) {
      return true;
    }
  }
  return false;
}

export function findMatchingCanonicalRoot(
  canonicalTarget: string,
  canonicalRoots: readonly string[],
  platform: NodeJS.Platform = process.platform,
): string | null {
  let best: string | null = null;
  let bestKeyLen = -1;
  for (const root of canonicalRoots) {
    if (isPathWithinCanonicalRoots(canonicalTarget, [root], platform)) {
      const keyLen = normalizeCompareKey(root, platform).length;
      if (keyLen > bestKeyLen) {
        best = root;
        bestKeyLen = keyLen;
      }
    }
  }
  return best;
}

/**
 * Prevents Windows SMB/WebDAV NTLM credential leaks and device-path access by
 * rejecting UNC/device paths BEFORE any filesystem syscall (realpath/lstat) runs,
 * unless an allowed root explicitly shares the same UNC share prefix.
 */
export function assertNotDisallowedUncOrDevicePath(
  inputPath: string,
  allowedRoots: readonly string[],
  label = "path",
  platform: NodeJS.Platform = process.platform,
): void {
  if (!isUncOrDevicePath(inputPath)) return;
  const trimmed = inputPath.trim();
  if (/^\\\\\.\\/.test(trimmed) || (/^\\\\\?\\/.test(trimmed) && !/^\\\\\?\\UNC\\/i.test(trimmed))) {
    throw new Error(
      `Refusing to access ${label} via device/extended path outside allowed workspace boundary: ${inputPath}`,
    );
  }
  const targetShare = getUncSharePrefix(trimmed, platform);
  if (targetShare) {
    for (const root of allowedRoots) {
      const rootShare = getUncSharePrefix(root, platform);
      if (rootShare && rootShare === targetShare) {
        return;
      }
    }
  }
  throw new Error(
    `Refusing to access ${label} via UNC path outside allowed workspace boundary: ${inputPath}`,
  );
}

const realpathNativeAsync =
  typeof fs.realpath?.native === "function"
    ? promisify(fs.realpath.native)
    : fsp.realpath;
const realpathAsync = (p: string): Promise<string> => realpathNativeAsync(p);
const realpathSyncNative =
  typeof fs.realpathSync.native === "function" ? fs.realpathSync.native : fs.realpathSync;

function isNotFoundError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
}

/**
 * Resolves a path to its physical location while following symlinks (including
 * dangling symlinks and symlinked ancestor directories) against their PHYSICAL
 * parent directory. Fails closed on permission/ELOOP errors and symlink depth overflow.
 */
export async function canonicalizeBoundaryPath(
  inputPath: string,
  allowedRootsForUncCheck: readonly string[] = [],
): Promise<string> {
  let currentPath = path.resolve(expandHome(inputPath));

  for (let depth = 0; depth < MAX_SYMLINK_DEPTH; depth++) {
    assertNotDisallowedUncOrDevicePath(currentPath, allowedRootsForUncCheck, "path");
    try {
      return await realpathAsync(currentPath);
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }

    // Target does not exist or traverses a dangling symlink. Walk up to the deepest
    // existing entry; if it is a symlink, resolve its target relative to its PHYSICAL parent.
    const trailing: string[] = [];
    let probe = currentPath;
    let followedSymlink = false;

    while (true) {
      let lst: fs.Stats | null = null;
      try {
        lst = await fsp.lstat(probe);
      } catch (err) {
        if (!isNotFoundError(err)) {
          throw err;
        }
      }

      if (lst) {
        if (lst.isSymbolicLink()) {
          const linkTarget = await fsp.readlink(probe);
          assertNotDisallowedUncOrDevicePath(
            linkTarget,
            allowedRootsForUncCheck,
            "symlink target",
          );
          const physicalParent = await realpathAsync(path.dirname(probe));
          const resolvedLink = path.resolve(physicalParent, linkTarget);
          currentPath =
            trailing.length > 0
              ? path.join(resolvedLink, ...[...trailing].reverse())
              : resolvedLink;
          followedSymlink = true;
          break;
        }
        const realProbe = await realpathAsync(probe);
        return trailing.length > 0
          ? path.join(realProbe, ...[...trailing].reverse())
          : realProbe;
      }

      const parent = path.dirname(probe);
      if (parent === probe) {
        return currentPath;
      }
      trailing.push(path.basename(probe));
      probe = parent;
    }

    if (!followedSymlink) {
      return currentPath;
    }
  }

  throw new Error(
    `Too many levels of symbolic links while resolving: ${path.resolve(expandHome(inputPath))}`,
  );
}

export function canonicalizeBoundaryPathSync(
  inputPath: string,
  allowedRootsForUncCheck: readonly string[] = [],
): string {
  let currentPath = path.resolve(expandHome(inputPath));

  for (let depth = 0; depth < MAX_SYMLINK_DEPTH; depth++) {
    assertNotDisallowedUncOrDevicePath(currentPath, allowedRootsForUncCheck, "path");
    try {
      return realpathSyncNative(currentPath);
    } catch (err) {
      if (!isNotFoundError(err)) {
        throw err;
      }
    }

    const trailing: string[] = [];
    let probe = currentPath;
    let followedSymlink = false;

    while (true) {
      let lst: fs.Stats | null = null;
      try {
        lst = fs.lstatSync(probe);
      } catch (err) {
        if (!isNotFoundError(err)) {
          throw err;
        }
      }

      if (lst) {
        if (lst.isSymbolicLink()) {
          const linkTarget = fs.readlinkSync(probe);
          assertNotDisallowedUncOrDevicePath(
            linkTarget,
            allowedRootsForUncCheck,
            "symlink target",
          );
          const physicalParent = realpathSyncNative(path.dirname(probe));
          const resolvedLink = path.resolve(physicalParent, linkTarget);
          currentPath =
            trailing.length > 0
              ? path.join(resolvedLink, ...[...trailing].reverse())
              : resolvedLink;
          followedSymlink = true;
          break;
        }
        const realProbe = realpathSyncNative(probe);
        return trailing.length > 0
          ? path.join(realProbe, ...[...trailing].reverse())
          : realProbe;
      }

      const parent = path.dirname(probe);
      if (parent === probe) {
        return currentPath;
      }
      trailing.push(path.basename(probe));
      probe = parent;
    }

    if (!followedSymlink) {
      return currentPath;
    }
  }

  throw new Error(
    `Too many levels of symbolic links while resolving: ${path.resolve(expandHome(inputPath))}`,
  );
}

export async function canonicalizeAllowedRoots(
  roots: readonly string[],
): Promise<string[]> {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const r of roots) {
    if (!r || !r.trim()) continue;
    const trimmed = r.trim();
    const canon = await canonicalizeBoundaryPath(trimmed, [trimmed]);
    const key = normalizeCompareKey(canon);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(canon);
  }
  return out;
}

export function canonicalizeAllowedRootsSync(
  roots: readonly string[],
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const r of roots) {
    if (!r || !r.trim()) continue;
    const trimmed = r.trim();
    const canon = canonicalizeBoundaryPathSync(trimmed, [trimmed]);
    const key = normalizeCompareKey(canon);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(canon);
  }
  return out;
}

export function intersectCanonicalRoots(
  ceilingRoots: readonly string[],
  candidateRoots: readonly string[],
  platform: NodeJS.Platform = process.platform,
): string[] {
  const result: string[] = [];
  const seen = new Set<string>();
  const add = (p: string): void => {
    const key = normalizeCompareKey(p, platform);
    if (seen.has(key)) return;
    seen.add(key);
    result.push(p);
  };
  for (const cand of candidateRoots) {
    if (isPathWithinCanonicalRoots(cand, ceilingRoots, platform)) {
      add(cand);
    }
  }
  for (const ceil of ceilingRoots) {
    if (isPathWithinCanonicalRoots(ceil, candidateRoots, platform)) {
      add(ceil);
    }
  }
  return result;
}

export async function assertPathWithinAllowedRoots(
  targetPath: string,
  canonicalRoots: readonly string[],
  label = "path",
): Promise<string> {
  if (canonicalRoots.length === 0) {
    throw new Error(
      `Refusing to access ${label}: allowed workspace root list is empty.`,
    );
  }
  assertNotDisallowedUncOrDevicePath(targetPath, canonicalRoots, label);
  const canonicalTarget = await canonicalizeBoundaryPath(targetPath, canonicalRoots);
  if (!isPathWithinCanonicalRoots(canonicalTarget, canonicalRoots)) {
    throw new Error(
      `Refusing to access ${label} outside allowed workspace boundary: ${targetPath}`,
    );
  }
  return canonicalTarget;
}

export async function enforceBoundary(
  allowedRoots: readonly string[] | undefined,
  targets: readonly BoundaryTarget[],
): Promise<
  | { ok: true; canonicalRoots: string[] | undefined; resolvedTargets: string[] }
  | { ok: false; error: string }
> {
  if (!allowedRoots || allowedRoots.length === 0) {
    return {
      ok: true,
      canonicalRoots: undefined,
      resolvedTargets: targets.map((t) => t.path),
    };
  }
  try {
    const canonicalRoots = await canonicalizeAllowedRoots(allowedRoots);
    const resolvedTargets = await Promise.all(
      targets.map((t) => assertPathWithinAllowedRoots(t.path, canonicalRoots, t.label)),
    );
    return { ok: true, canonicalRoots, resolvedTargets };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
