#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { auditChangelog, runGovernanceAudit } from './check-governance.mjs';
import { assertProtocolNoNodeImports } from './test-affected.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_ROOT = path.resolve(__dirname, '..');

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const TAG_RE = /^v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;
const IDENTIFIER_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CHANGELOG_ALLOWED_TYPES = ['Added', 'Changed', 'Deprecated', 'Removed', 'Fixed', 'Security'];

const PACKAGE_MANIFEST_FILES = [
  'package.json',
  'packages/protocol/package.json',
  'packages/notifier/package.json',
  'packages/relay/package.json',
  'packages/bridge/package.json',
  'packages/pwa/package.json',
];

const EXPECTED_INTERNAL_DEPS = {
  'packages/notifier/package.json': ['@synodx/protocol'],
  'packages/relay/package.json': ['@synodx/protocol'],
  'packages/bridge/package.json': ['@synodx/protocol', '@synodx/notifier'],
  'packages/pwa/package.json': ['@synodx/protocol'],
};

const ALLOWED_LOCKFILE_ENTRIES = [
  { path: '$.version', keys: ['version'] },
  { path: '$.packages[""].version', keys: ['packages', '', 'version'] },
  { path: '$.packages["packages/protocol"].version', keys: ['packages', 'packages/protocol', 'version'] },
  { path: '$.packages["packages/notifier"].version', keys: ['packages', 'packages/notifier', 'version'] },
  {
    path: '$.packages["packages/notifier"].dependencies["@synodx/protocol"]',
    keys: ['packages', 'packages/notifier', 'dependencies', '@synodx/protocol'],
  },
  { path: '$.packages["packages/relay"].version', keys: ['packages', 'packages/relay', 'version'] },
  {
    path: '$.packages["packages/relay"].dependencies["@synodx/protocol"]',
    keys: ['packages', 'packages/relay', 'dependencies', '@synodx/protocol'],
  },
  { path: '$.packages["packages/bridge"].version', keys: ['packages', 'packages/bridge', 'version'] },
  {
    path: '$.packages["packages/bridge"].dependencies["@synodx/protocol"]',
    keys: ['packages', 'packages/bridge', 'dependencies', '@synodx/protocol'],
  },
  {
    path: '$.packages["packages/bridge"].dependencies["@synodx/notifier"]',
    keys: ['packages', 'packages/bridge', 'dependencies', '@synodx/notifier'],
  },
  { path: '$.packages["packages/pwa"].version', keys: ['packages', 'packages/pwa', 'version'] },
  {
    path: '$.packages["packages/pwa"].dependencies["@synodx/protocol"]',
    keys: ['packages', 'packages/pwa', 'dependencies', '@synodx/protocol'],
  },
];

export const ALLOWED_LOCKFILE_DIFF_PATHS = Object.freeze(ALLOWED_LOCKFILE_ENTRIES.map((e) => e.path));
const ALLOWED_LOCKFILE_DIFF_SET = new Set(ALLOWED_LOCKFILE_DIFF_PATHS);

const FORBIDDEN_ARCHIVE_PREFIXES = [
  'coordination/',
  '.agents/',
  '.claude/',
  '.cursor/',
  '.spec-packs/',
  'node_modules/',
];

const FORBIDDEN_ARCHIVE_EXACT = new Set([
  'coordination',
  '.agents',
  '.claude',
  '.cursor',
  '.spec-packs',
  'AGENTS.md',
  'node_modules',
]);

function sha256Buf(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function sha256File(filePath) {
  return sha256Buf(readFileSync(filePath));
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function formatJsonPath(parent, key) {
  return IDENTIFIER_KEY_RE.test(key) ? `${parent}.${key}` : `${parent}[${JSON.stringify(key)}]`;
}

function getNestedValue(obj, keys) {
  let cur = obj;
  for (const key of keys) {
    if (!isPlainObject(cur) || !Object.prototype.hasOwnProperty.call(cur, key)) return undefined;
    cur = cur[key];
  }
  return cur;
}

function collectJsonDiffs(baseVal, currVal, jsonPath, diffs) {
  if (Object.is(baseVal, currVal)) return;
  if (isPlainObject(baseVal) && isPlainObject(currVal)) {
    const keys = [...new Set([...Object.keys(baseVal), ...Object.keys(currVal)])].sort();
    for (const key of keys) {
      collectJsonDiffs(baseVal[key], currVal[key], formatJsonPath(jsonPath, key), diffs);
    }
    return;
  }
  if (Array.isArray(baseVal) && Array.isArray(currVal)) {
    const maxLen = Math.max(baseVal.length, currVal.length);
    for (let i = 0; i < maxLen; i += 1) {
      collectJsonDiffs(baseVal[i], currVal[i], `${jsonPath}[${i}]`, diffs);
    }
    return;
  }
  diffs.push({ path: jsonPath, baseValue: baseVal, currentValue: currVal });
}

export function diffPackageLockAllowedPaths(baseLock, currentLock, targetVersion) {
  const diffs = [];
  collectJsonDiffs(baseLock, currentLock, '$', diffs);
  const allowedDiffs = [];
  const disallowedDiffs = [];
  for (const diff of diffs) {
    if (ALLOWED_LOCKFILE_DIFF_SET.has(diff.path)) allowedDiffs.push(diff);
    else disallowedDiffs.push(diff);
  }
  const versionMismatches = [];
  if (targetVersion !== undefined) {
    for (const entry of ALLOWED_LOCKFILE_ENTRIES) {
      const actual = getNestedValue(currentLock, entry.keys);
      if (actual !== targetVersion) {
        versionMismatches.push({ path: entry.path, expected: targetVersion, actual });
      }
    }
  }
  return {
    ok: disallowedDiffs.length === 0 && versionMismatches.length === 0,
    allowedDiffs,
    disallowedDiffs,
    versionMismatches,
  };
}

function runGitText(repoRoot, args) {
  return execFileSync('git', args, {
    cwd: repoRoot,
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function runGitBuffer(repoRoot, args) {
  return execFileSync('git', args, {
    cwd: repoRoot,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function extractExternalDepSnapshot(pkg) {
  const filterExternal = (map) => {
    const out = {};
    for (const key of Object.keys(map ?? {}).sort()) {
      if (!key.startsWith('@synodx/')) out[key] = map[key];
    }
    return out;
  };
  const sortAll = (map) => {
    const out = {};
    for (const key of Object.keys(map ?? {}).sort()) out[key] = map[key];
    return out;
  };
  return {
    dependencies: filterExternal(pkg.dependencies),
    devDependencies: sortAll(pkg.devDependencies),
    optionalDependencies: sortAll(pkg.optionalDependencies),
    peerDependencies: sortAll(pkg.peerDependencies),
  };
}

async function loadProtocolCompatMatrix(repoRoot, targetVersion, violations) {
  const srcTypesAbs = path.join(repoRoot, 'packages/protocol/src/types.ts');
  let srcVersion = null;
  if (existsSync(srcTypesAbs)) {
    const srcText = readFileSync(srcTypesAbs, 'utf-8');
    const match = /protocol_package_version:\s*['"]([^'"]+)['"]/.exec(srcText);
    srcVersion = match ? match[1] : null;
    if (srcVersion !== targetVersion) {
      violations.push({
        code: 'protocol_compat_src_version_mismatch',
        expected: targetVersion,
        actual: srcVersion,
      });
    }
  }
  const distAbs = path.join(repoRoot, 'packages/protocol/dist/index.js');
  if (existsSync(distAbs)) {
    const mod = await import(`${pathToFileURL(distAbs).href}?t=${Date.now()}`);
    const matrix = mod.PROTOCOL_COMPAT_MATRIX ?? null;
    if (!matrix || matrix.protocol_package_version !== targetVersion) {
      violations.push({
        code: 'protocol_compat_dist_version_mismatch',
        expected: targetVersion,
        actual: matrix?.protocol_package_version ?? null,
      });
    }
    return matrix;
  }
  if (srcVersion === null) {
    violations.push({ code: 'missing_protocol_compat_matrix' });
    return null;
  }
  return { protocol_package_version: srcVersion };
}

function checkManifestInternalDeps(rel, pkg, targetVersion, violations) {
  for (const depName of EXPECTED_INTERNAL_DEPS[rel] ?? []) {
    const actual = pkg.dependencies?.[depName];
    if (actual !== targetVersion) {
      violations.push({
        code: 'internal_dependency_version_mismatch',
        path: rel,
        dependency: depName,
        expected: targetVersion,
        actual: actual ?? null,
      });
    }
  }
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies']) {
    for (const [depName, depVer] of Object.entries(pkg[field] ?? {})) {
      if (depName.startsWith('@synodx/') && depVer !== targetVersion) {
        violations.push({
          code: 'internal_dependency_version_mismatch',
          path: rel,
          dependency: depName,
          expected: targetVersion,
          actual: depVer,
        });
      }
    }
  }
}

async function verifyVersionParity(repoRoot, targetVersion) {
  const violations = [];
  if (!SEMVER_RE.test(targetVersion)) {
    violations.push({ code: 'invalid_semver', version: targetVersion });
  }
  for (const rel of PACKAGE_MANIFEST_FILES) {
    const abs = path.join(repoRoot, rel);
    if (!existsSync(abs)) {
      violations.push({ code: 'missing_package_manifest', path: rel });
      continue;
    }
    const pkg = JSON.parse(readFileSync(abs, 'utf-8'));
    if (pkg.version !== targetVersion) {
      violations.push({
        code: 'package_version_mismatch',
        path: rel,
        expected: targetVersion,
        actual: pkg.version ?? null,
      });
    }
    checkManifestInternalDeps(rel, pkg, targetVersion, violations);
  }
  const lockAbs = path.join(repoRoot, 'package-lock.json');
  if (!existsSync(lockAbs)) {
    violations.push({ code: 'missing_package_lock' });
  } else {
    const lock = JSON.parse(readFileSync(lockAbs, 'utf-8'));
    for (const entry of ALLOWED_LOCKFILE_ENTRIES) {
      const actual = getNestedValue(lock, entry.keys);
      if (actual !== targetVersion) {
        violations.push({
          code: 'lockfile_version_mismatch',
          path: entry.path,
          expected: targetVersion,
          actual: actual ?? null,
        });
      }
    }
  }
  const protocolCompatMatrix = await loadProtocolCompatMatrix(repoRoot, targetVersion, violations);
  return { ok: violations.length === 0, targetVersion, protocolCompatMatrix, violations };
}

function verifyBaseRefInvariance(repoRoot, baseRef, targetVersion, targetTreeRoot = repoRoot) {
  const violations = [];
  let baseCommit;
  try {
    baseCommit = runGitText(repoRoot, ['rev-parse', '--verify', `${baseRef}^{commit}`]);
  } catch (err) {
    return {
      ok: false,
      baseRef,
      baseCommit: null,
      lockfileDiff: null,
      dockerfileSha256: null,
      violations: [{ code: 'invalid_base_ref', baseRef, detail: String(err.message) }],
    };
  }
  const baseLock = JSON.parse(runGitText(repoRoot, ['show', `${baseCommit}:package-lock.json`]));
  const currentLock = JSON.parse(readFileSync(path.join(targetTreeRoot, 'package-lock.json'), 'utf-8'));
  const lockfileDiff = diffPackageLockAllowedPaths(baseLock, currentLock, targetVersion);
  if (!lockfileDiff.ok) {
    violations.push({
      code: 'lockfile_disallowed_diff',
      disallowedDiffs: lockfileDiff.disallowedDiffs,
      versionMismatches: lockfileDiff.versionMismatches,
    });
  }
  for (const rel of PACKAGE_MANIFEST_FILES) {
    const basePkg = JSON.parse(runGitText(repoRoot, ['show', `${baseCommit}:${rel}`]));
    const currPkg = JSON.parse(readFileSync(path.join(targetTreeRoot, rel), 'utf-8'));
    const baseDeps = JSON.stringify(extractExternalDepSnapshot(basePkg));
    const currDeps = JSON.stringify(extractExternalDepSnapshot(currPkg));
    if (baseDeps !== currDeps) {
      violations.push({ code: 'external_dependency_drift', path: rel });
    }
  }
  const baseDockerSha = sha256Buf(runGitBuffer(repoRoot, ['show', `${baseCommit}:deploy/Dockerfile`]));
  const currDockerSha = sha256File(path.join(targetTreeRoot, 'deploy/Dockerfile'));
  if (baseDockerSha !== currDockerSha) {
    violations.push({
      code: 'dockerfile_sha256_drift',
      expected: baseDockerSha,
      actual: currDockerSha,
    });
  }
  return {
    ok: violations.length === 0,
    baseRef,
    baseCommit,
    lockfileDiff,
    dockerfileSha256: currDockerSha,
    violations,
  };
}

function isValidIsoDate(isoDate) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const d = new Date(Date.UTC(year, month - 1, day));
  return d.getUTCFullYear() === year && d.getUTCMonth() === month - 1 && d.getUTCDate() === day;
}

export function verifyChangelogForRelease(repoRoot, targetVersion) {
  const abs = path.join(repoRoot, 'CHANGELOG.md');
  if (!existsSync(abs)) {
    return { ok: false, version: targetVersion, date: null, contentLines: 0, violations: [{ code: 'missing_changelog' }] };
  }
  const audit = auditChangelog(repoRoot, {
    'CHANGELOG.md': {
      require_unreleased: true,
      require_dated_section: true,
      require_reverse_chronological: true,
      allowed_change_types: CHANGELOG_ALLOWED_TYPES,
    },
  });
  const violations = [...audit.violations];
  const lines = readFileSync(abs, 'utf-8').replace(/\r\n/g, '\n').split('\n');
  const escaped = targetVersion.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const targetRe = new RegExp(`^##\\s+\\[${escaped}\\]\\s+-\\s+(\\d{4}-\\d{2}-\\d{2})\\s*$`);
  let matchedIdx = -1;
  let date = null;
  for (let i = 0; i < lines.length; i += 1) {
    const m = targetRe.exec(lines[i]);
    if (m) {
      matchedIdx = i;
      date = m[1];
      break;
    }
  }
  if (matchedIdx < 0) {
    violations.push({ code: 'changelog_missing_release_section', version: targetVersion });
    return { ok: false, version: targetVersion, date: null, contentLines: 0, violations };
  }
  if (!isValidIsoDate(date)) {
    violations.push({ code: 'changelog_invalid_calendar_date', version: targetVersion, date });
  }
  let contentLines = 0;
  for (let i = matchedIdx + 1; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (/^##\s+/.test(trimmed)) break;
    if (!trimmed || /^###\s+/.test(trimmed)) continue;
    contentLines += 1;
  }
  if (contentLines === 0) {
    violations.push({ code: 'changelog_empty_release_section', version: targetVersion });
  }
  return { ok: violations.length === 0, version: targetVersion, date, contentLines, violations };
}

function verifyGitTagPointsToHead(repoRoot, tag) {
  const violations = [];
  let headCommit = null;
  let tagCommit = null;
  try {
    headCommit = runGitText(repoRoot, ['rev-parse', 'HEAD']);
  } catch (err) {
    violations.push({ code: 'git_head_unavailable', detail: String(err.message) });
    return { ok: false, tag, tagCommit, headCommit, violations };
  }
  try {
    runGitText(repoRoot, ['show-ref', '--verify', `refs/tags/${tag}`]);
    tagCommit = runGitText(repoRoot, ['rev-parse', '--verify', `${tag}^{commit}`]);
  } catch {
    violations.push({ code: 'git_tag_not_found', tag });
    return { ok: false, tag, tagCommit, headCommit, violations };
  }
  if (tagCommit !== headCommit) {
    violations.push({ code: 'git_tag_commit_mismatch', tag, tagCommit, headCommit });
  }
  return { ok: violations.length === 0, tag, tagCommit, headCommit, violations };
}

function findLeakedArchiveEntries(extractDir) {
  const leaks = [];
  const walk = (dir) => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, ent.name);
      const rel = path.relative(extractDir, abs).replace(/\\/g, '/');
      if (
        FORBIDDEN_ARCHIVE_EXACT.has(rel) ||
        FORBIDDEN_ARCHIVE_PREFIXES.some((prefix) => rel.startsWith(prefix))
      ) {
        leaks.push(rel);
        continue;
      }
      if (ent.isFile() && (ent.name === '.env' || (ent.name.startsWith('.env.') && ent.name !== '.env.example'))) {
        leaks.push(rel);
      }
      if (ent.isDirectory()) walk(abs);
    }
  };
  walk(extractDir);
  return leaks.sort();
}

function verifyChecksumsFile(packDir, expectedFiles, violations) {
  const checksumsAbs = path.join(packDir, 'SHA256SUMS');
  const lines = readFileSync(checksumsAbs, 'utf-8').replace(/\r\n/g, '\n').trim().split('\n').filter(Boolean);
  const seen = new Set();
  for (const line of lines) {
    const m = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (!m) {
      violations.push({ code: 'malformed_sha256sums_line', line });
      continue;
    }
    const [, expectedSha, fileName] = m;
    const fileAbs = path.join(packDir, fileName);
    if (!existsSync(fileAbs)) {
      violations.push({ code: 'missing_checksummed_artifact', fileName });
      continue;
    }
    const actualSha = sha256File(fileAbs);
    if (actualSha !== expectedSha) {
      violations.push({ code: 'artifact_sha256_mismatch', fileName, expected: expectedSha, actual: actualSha });
    }
    seen.add(fileName);
  }
  for (const reqFile of expectedFiles) {
    if (!seen.has(reqFile)) violations.push({ code: 'missing_sha256sums_entry', fileName: reqFile });
  }
}

function verifyExtractedManifestsAndBase(extractDir, expectedVersion, context, violations) {
  for (const rel of PACKAGE_MANIFEST_FILES) {
    const abs = path.join(extractDir, rel);
    if (!existsSync(abs)) {
      violations.push({ code: 'extracted_missing_manifest', path: rel });
      continue;
    }
    const pkg = JSON.parse(readFileSync(abs, 'utf-8'));
    if (pkg.version !== expectedVersion) {
      violations.push({ code: 'extracted_package_version_mismatch', path: rel, expected: expectedVersion, actual: pkg.version ?? null });
    }
    const internalViolations = [];
    checkManifestInternalDeps(rel, pkg, expectedVersion, internalViolations);
    for (const v of internalViolations) {
      violations.push({ ...v, code: `extracted_${v.code}` });
    }
    for (const section of ['dependencies', 'devDependencies']) {
      for (const [depName, depSpec] of Object.entries(pkg[section] ?? {})) {
        if (depName.startsWith('@synodx/') && depSpec !== expectedVersion) {
          violations.push({
            code: 'extracted_internal_dependency_mismatch',
            path: rel,
            dependency: depName,
            expected: expectedVersion,
            actual: depSpec,
          });
        }
      }
    }
  }
  const lockAbs = path.join(extractDir, 'package-lock.json');
  if (!existsSync(lockAbs)) {
    violations.push({ code: 'extracted_missing_lockfile' });
  } else {
    const lock = JSON.parse(readFileSync(lockAbs, 'utf-8'));
    if (lock.version !== expectedVersion) {
      violations.push({ code: 'extracted_lockfile_version_mismatch', expected: expectedVersion, actual: lock.version ?? null });
    }
  }
  const extractedChangelog = verifyChangelogForRelease(extractDir, expectedVersion);
  if (!extractedChangelog.ok) {
    for (const v of extractedChangelog.violations) {
      violations.push({ ...v, code: `extracted_${v.code}` });
    }
  }
  if (context?.baseRef && context?.repoRoot && existsSync(lockAbs)) {
    const extractedBase = verifyBaseRefInvariance(context.repoRoot, context.baseRef, expectedVersion, extractDir);
    for (const v of extractedBase.violations) {
      violations.push({ ...v, code: `extracted_${v.code}` });
    }
  }
}

function verifyExtractedArchive(archiveAbs, expectedVersion, expectedDockerfileSha, violations, context = null) {
  const extractDir = mkdtempSync(path.join(os.tmpdir(), 'synodx-release-extract-'));
  try {
    execFileSync('tar', ['-xz'], {
      cwd: extractDir,
      input: readFileSync(archiveAbs),
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    verifyExtractedManifestsAndBase(extractDir, expectedVersion, context, violations);
    const dockerAbs = path.join(extractDir, 'deploy/Dockerfile');
    if (!existsSync(dockerAbs)) {
      violations.push({ code: 'extracted_missing_dockerfile' });
    } else if (expectedDockerfileSha && sha256File(dockerAbs) !== expectedDockerfileSha) {
      violations.push({
        code: 'extracted_dockerfile_sha256_mismatch',
        expected: expectedDockerfileSha,
        actual: sha256File(dockerAbs),
      });
    }
    const leaks = findLeakedArchiveEntries(extractDir);
    if (leaks.length > 0) {
      violations.push({ code: 'extracted_archive_leakage', entries: leaks });
    }
  } finally {
    rmSync(extractDir, { recursive: true, force: true });
  }
}

export function packAndVerifyRelease(options) {
  const {
    repoRoot = DEFAULT_ROOT,
    packDir,
    tag,
    version,
    baseRef = null,
    protocolCompatMatrix = null,
    dockerfileSha256 = null,
  } = options;
  const resolvedPackDir = path.resolve(packDir);
  mkdirSync(resolvedPackDir, { recursive: true });
  const commitSha = runGitText(repoRoot, ['rev-parse', 'HEAD']);
  const archiveFile = `synodx-remote-${tag}.tar.gz`;
  const archiveAbs = path.join(resolvedPackDir, archiveFile);
  execFileSync('git', ['-c', 'core.autocrlf=false', 'archive', '--format=tar.gz', '--output', archiveAbs, 'HEAD'], {
    cwd: repoRoot,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const archiveSha256 = sha256File(archiveAbs);
  const archiveBytes = statSync(archiveAbs).size;
  const effectiveDockerfileSha =
    dockerfileSha256 ??
    (existsSync(path.join(repoRoot, 'deploy/Dockerfile'))
      ? sha256File(path.join(repoRoot, 'deploy/Dockerfile'))
      : null);
  const manifest = {
    schema: 'synodx-release-manifest/1',
    version,
    tag,
    commit_sha: commitSha,
    base_ref: baseRef ?? null,
    protocol_compat_matrix: protocolCompatMatrix,
    dockerfile_sha256: effectiveDockerfileSha,
    archive_file: archiveFile,
    archive_sha256: archiveSha256,
    archive_bytes: archiveBytes,
    published: false,
  };
  const manifestAbs = path.join(resolvedPackDir, 'release-manifest.json');
  writeFileSync(manifestAbs, `${JSON.stringify(manifest, null, 2)}\n`, 'utf-8');
  const manifestSha256 = sha256File(manifestAbs);
  const checksumsAbs = path.join(resolvedPackDir, 'SHA256SUMS');
  writeFileSync(
    checksumsAbs,
    `${archiveSha256}  ${archiveFile}\n${manifestSha256}  release-manifest.json\n`,
    'utf-8',
  );
  const violations = [];
  verifyChecksumsFile(resolvedPackDir, [archiveFile, 'release-manifest.json'], violations);
  const rereadManifest = JSON.parse(readFileSync(manifestAbs, 'utf-8'));
  if (rereadManifest.published !== false || rereadManifest.commit_sha !== commitSha) {
    violations.push({ code: 'release_manifest_invariant_failed' });
  }
  verifyExtractedArchive(archiveAbs, version, effectiveDockerfileSha, violations, { repoRoot, baseRef });
  return {
    ok: violations.length === 0,
    packDir: resolvedPackDir,
    archiveFile,
    archiveSha256,
    archiveBytes,
    manifestPath: manifestAbs,
    checksumsPath: checksumsAbs,
    manifest: rereadManifest,
    violations,
  };
}

function resolveTargetTag(repoRoot, rawTag) {
  if (rawTag !== undefined && rawTag !== null) {
    const m = TAG_RE.exec(String(rawTag));
    if (!m) return { ok: false, tag: String(rawTag), version: null };
    return { ok: true, tag: String(rawTag), version: m[1] };
  }
  const pkgAbs = path.join(repoRoot, 'package.json');
  const version = existsSync(pkgAbs) ? JSON.parse(readFileSync(pkgAbs, 'utf-8')).version : null;
  if (typeof version !== 'string' || !SEMVER_RE.test(version)) {
    return { ok: false, tag: null, version: null };
  }
  return { ok: true, tag: `v${version}`, version };
}

export async function runReleaseCheck(options = {}) {
  const repoRoot = path.resolve(options.root ?? DEFAULT_ROOT);
  const resolved = resolveTargetTag(repoRoot, options.tag);
  if (!resolved.ok) {
    return {
      ok: false,
      error: 'invalid_release_tag',
      tag: resolved.tag,
    };
  }
  const { tag, version } = resolved;
  const versionParity = await verifyVersionParity(repoRoot, version);
  const baseRefCheck = options.baseRef
    ? verifyBaseRefInvariance(repoRoot, options.baseRef, version)
    : null;
  const changelog = verifyChangelogForRelease(repoRoot, version);
  const gitTag = options.verifyGitTag ? verifyGitTagPointsToHead(repoRoot, tag) : null;
  const governance = options.skipGovernance ? { ok: true, skipped: true } : runGovernanceAudit(repoRoot);
  let protocolPurity = { ok: true, violations: [] };
  try {
    assertProtocolNoNodeImports(repoRoot);
  } catch (err) {
    protocolPurity = { ok: false, violations: [{ code: String(err.message) }] };
  }
  const prePackOk =
    versionParity.ok &&
    (baseRefCheck ? baseRefCheck.ok : true) &&
    changelog.ok &&
    (gitTag ? gitTag.ok : true) &&
    governance.ok &&
    protocolPurity.ok;
  let pack = null;
  if (options.packDir && prePackOk) {
    const dockerfileSha =
      baseRefCheck?.dockerfileSha256 ??
      (existsSync(path.join(repoRoot, 'deploy/Dockerfile'))
        ? sha256File(path.join(repoRoot, 'deploy/Dockerfile'))
        : null);
    pack = packAndVerifyRelease({
      repoRoot,
      packDir: options.packDir,
      tag,
      version,
      baseRef: options.baseRef ?? null,
      protocolCompatMatrix: versionParity.protocolCompatMatrix,
      dockerfileSha256: dockerfileSha,
    });
  }
  return {
    ok: prePackOk && (pack ? pack.ok : true),
    tag,
    version,
    versionParity,
    baseRefCheck,
    changelog,
    gitTag,
    governance,
    protocolPurity,
    pack,
  };
}

export function parseReleaseCliArgs(argv) {
  const opts = {
    tag: null,
    baseRef: null,
    verifyGitTag: false,
    packDir: null,
    root: DEFAULT_ROOT,
    skipGovernance: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--verify-git-tag') opts.verifyGitTag = true;
    else if (arg === '--skip-governance') opts.skipGovernance = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--tag' && argv[i + 1]) { opts.tag = argv[i + 1]; i += 1; }
    else if (arg.startsWith('--tag=')) opts.tag = arg.slice('--tag='.length);
    else if (arg === '--base-ref' && argv[i + 1]) { opts.baseRef = argv[i + 1]; i += 1; }
    else if (arg.startsWith('--base-ref=')) opts.baseRef = arg.slice('--base-ref='.length);
    else if (arg === '--pack-dir' && argv[i + 1]) { opts.packDir = argv[i + 1]; i += 1; }
    else if (arg.startsWith('--pack-dir=')) opts.packDir = arg.slice('--pack-dir='.length);
    else if (arg === '--root' && argv[i + 1]) { opts.root = path.resolve(argv[i + 1]); i += 1; }
    else if (arg.startsWith('--root=')) opts.root = path.resolve(arg.slice('--root='.length));
    else throw new Error(`unknown_arg:${arg}`);
  }
  return opts;
}

async function main() {
  const opts = parseReleaseCliArgs(process.argv.slice(2));
  const report = await runReleaseCheck(opts);
  if (opts.json || !report.ok) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    const packed = report.pack ? `, packed=${report.pack.archiveFile}` : '';
    console.log(`[release-check] PASS (tag=${report.tag}, version=${report.version}${packed})`);
  }
  if (!report.ok) process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
