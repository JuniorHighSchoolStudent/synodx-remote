import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ALLOWED_LOCKFILE_DIFF_PATHS,
  diffPackageLockAllowedPaths,
  packAndVerifyRelease,
  parseReleaseCliArgs,
  runReleaseCheck,
  verifyChangelogForRelease,
} from './release-check.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RELEASE_WORKFLOW = path.join(REPO_ROOT, '.github/workflows/release.yml');
const RELEASE_SCRIPT = path.join(REPO_ROOT, 'scripts/release-check.mjs');
const BASE_S6_COMMIT = '9ad5945151bdbce1c19d6d5a42cb4b8a2c7947ee';

const tmpDirs: string[] = [];

function makeTmpDir(prefix: string): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf-8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Release Test',
      GIT_AUTHOR_EMAIL: 'release-test@synodx.local',
      GIT_COMMITTER_NAME: 'Release Test',
      GIT_COMMITTER_EMAIL: 'release-test@synodx.local',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function buildLockFixture(version: string): Record<string, unknown> {
  return {
    name: 'synodx-remote',
    version,
    lockfileVersion: 3,
    requires: true,
    packages: {
      '': {
        name: 'synodx-remote',
        version,
        workspaces: ['packages/*'],
        devDependencies: { typescript: '^5.8.2', vitest: '^3.1.1' },
      },
      'node_modules/ws': {
        version: '8.18.1',
        resolved: 'https://registry.npmjs.org/ws/-/ws-8.18.1.tgz',
        integrity: 'sha512-dummy',
      },
      'packages/protocol': {
        name: '@synodx/protocol',
        version,
      },
      'packages/notifier': {
        name: '@synodx/notifier',
        version,
        dependencies: { '@synodx/protocol': version },
      },
      'packages/relay': {
        name: '@synodx/relay',
        version,
        dependencies: { '@synodx/protocol': version, ws: '^8.18.1' },
      },
      'packages/bridge': {
        name: '@synodx/bridge',
        version,
        dependencies: {
          '@synodx/notifier': version,
          '@synodx/protocol': version,
          ws: '^8.18.1',
        },
      },
      'packages/pwa': {
        name: '@synodx/pwa',
        version,
        dependencies: { '@synodx/protocol': version, react: '^19.1.0' },
      },
    },
  };
}

function writeJson(filePath: string, value: unknown): void {
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`, 'utf-8');
}

function writeWorkspaceFiles(root: string, version: string, changelogText: string): void {
  writeJson(path.join(root, 'package.json'), {
    name: 'synodx-remote',
    version,
    private: true,
    type: 'module',
    workspaces: ['packages/*'],
    devDependencies: { typescript: '^5.8.2', vitest: '^3.1.1' },
  });
  writeJson(path.join(root, 'packages/protocol/package.json'), {
    name: '@synodx/protocol',
    version,
    type: 'module',
  });
  writeJson(path.join(root, 'packages/notifier/package.json'), {
    name: '@synodx/notifier',
    version,
    dependencies: { '@synodx/protocol': version },
  });
  writeJson(path.join(root, 'packages/relay/package.json'), {
    name: '@synodx/relay',
    version,
    dependencies: { '@synodx/protocol': version, ws: '^8.18.1' },
  });
  writeJson(path.join(root, 'packages/bridge/package.json'), {
    name: '@synodx/bridge',
    version,
    dependencies: {
      '@synodx/notifier': version,
      '@synodx/protocol': version,
      ws: '^8.18.1',
    },
  });
  writeJson(path.join(root, 'packages/pwa/package.json'), {
    name: '@synodx/pwa',
    version,
    dependencies: { '@synodx/protocol': version, react: '^19.1.0' },
  });
  writeJson(path.join(root, 'package-lock.json'), buildLockFixture(version));

  mkdirSync(path.join(root, 'packages/protocol/src'), { recursive: true });
  writeFileSync(
    path.join(root, 'packages/protocol/src/types.ts'),
    `export const PROTOCOL_COMPAT_MATRIX = {\n  protocol_package_version: '${version}',\n} as const;\n`,
    'utf-8',
  );
  mkdirSync(path.join(root, 'packages/protocol/dist'), { recursive: true });
  writeFileSync(
    path.join(root, 'packages/protocol/dist/index.js'),
    `export const PROTOCOL_COMPAT_MATRIX = { protocol_package_version: '${version}', wire_schema: 'synodx-relay-wire/1' };\n`,
    'utf-8',
  );
  mkdirSync(path.join(root, 'deploy'), { recursive: true });
  writeFileSync(
    path.join(root, 'deploy/Dockerfile'),
    'FROM node:24-alpine\nWORKDIR /app\nCMD ["node", "packages/relay/dist/cli.js"]\n',
    'utf-8',
  );
  writeFileSync(
    path.join(root, 'deploy/.env.example'),
    'ENABLE_WECOM_EGRESS=false\nRELAY_HOST_SECRET_PREVIOUS=\n',
    'utf-8',
  );
  writeFileSync(path.join(root, 'CHANGELOG.md'), changelogText, 'utf-8');
}

function validChangelog(version: string): string {
  return [
    '# Changelog',
    '',
    '## [Unreleased]',
    '',
    `## [${version}] - 2026-12-28`,
    '',
    '### Added',
    '',
    '- Release engineering gate, key rotation, and RBAC hardening.',
    '',
    '## [0.1.0] - 2026-12-27',
    '',
    '### Added',
    '',
    '- Initial baseline.',
    '',
  ].join('\n');
}

function createReleaseRepoFixture(): { root: string; baseSha: string; headSha: string } {
  const root = makeTmpDir('synodx-release-repo-');
  git(root, ['init', '-b', 'main']);
  writeWorkspaceFiles(root, '0.1.0', validChangelog('0.1.0').replace(/## \[0\.1\.0\] - 2026-12-27[\s\S]*$/, ''));
  git(root, ['add', '.']);
  git(root, ['commit', '-m', 'chore: base 0.1.0']);
  const baseSha = git(root, ['rev-parse', 'HEAD']);

  writeWorkspaceFiles(root, '0.2.0', validChangelog('0.2.0'));
  git(root, ['add', '.']);
  git(root, ['commit', '-m', 'release: bump to 0.2.0']);
  const headSha = git(root, ['rev-parse', 'HEAD']);
  return { root, baseSha, headSha };
}

describe('scripts/release-check.mjs (AC-S7-04a)', () => {
  it('defines the exact 12-path package-lock.json diff allowlist and accepts clean 0.1.0 -> 0.2.0 bumps', () => {
    expect(ALLOWED_LOCKFILE_DIFF_PATHS).toEqual([
      '$.version',
      '$.packages[""].version',
      '$.packages["packages/protocol"].version',
      '$.packages["packages/notifier"].version',
      '$.packages["packages/notifier"].dependencies["@synodx/protocol"]',
      '$.packages["packages/relay"].version',
      '$.packages["packages/relay"].dependencies["@synodx/protocol"]',
      '$.packages["packages/bridge"].version',
      '$.packages["packages/bridge"].dependencies["@synodx/protocol"]',
      '$.packages["packages/bridge"].dependencies["@synodx/notifier"]',
      '$.packages["packages/pwa"].version',
      '$.packages["packages/pwa"].dependencies["@synodx/protocol"]',
    ]);

    const res = diffPackageLockAllowedPaths(buildLockFixture('0.1.0'), buildLockFixture('0.2.0'), '0.2.0');
    expect(res.ok).toBe(true);
    expect(res.allowedDiffs).toHaveLength(12);
    expect(res.disallowedDiffs).toEqual([]);
    expect(res.versionMismatches).toEqual([]);
  });

  it('rejects any 13th-path mutation or missed workspace version in package-lock.json', () => {
    const base = buildLockFixture('0.1.0');

    // Case 1: external package version drift
    const mutatedExternal = buildLockFixture('0.2.0') as { packages: Record<string, Record<string, unknown>> };
    mutatedExternal.packages['node_modules/ws']!.version = '8.18.2';
    const extRes = diffPackageLockAllowedPaths(base, mutatedExternal, '0.2.0');
    expect(extRes.ok).toBe(false);
    expect(extRes.disallowedDiffs.map((d: { path: string }) => d.path)).toEqual([
      '$.packages["node_modules/ws"].version',
    ]);

    // Case 2: adding an extra dependency to a workspace entry
    const addedDep = buildLockFixture('0.2.0') as {
      packages: Record<string, { dependencies?: Record<string, string> }>;
    };
    addedDep.packages['packages/relay']!.dependencies!.lodash = '^4.17.21';
    const addRes = diffPackageLockAllowedPaths(base, addedDep, '0.2.0');
    expect(addRes.ok).toBe(false);
    expect(addRes.disallowedDiffs.map((d: { path: string }) => d.path)).toEqual([
      '$.packages["packages/relay"].dependencies.lodash',
    ]);

    // Case 3: missed update on one of the 12 allowed paths
    const missed = buildLockFixture('0.2.0') as {
      packages: Record<string, { dependencies?: Record<string, string> }>;
    };
    missed.packages['packages/bridge']!.dependencies!['@synodx/notifier'] = '0.1.0';
    const missRes = diffPackageLockAllowedPaths(base, missed, '0.2.0');
    expect(missRes.ok).toBe(false);
    expect(missRes.versionMismatches).toEqual([
      {
        path: '$.packages["packages/bridge"].dependencies["@synodx/notifier"]',
        expected: '0.2.0',
        actual: '0.1.0',
      },
    ]);
  });

  it('verifies the real repository package-lock.json diff against S6 base 9ad5945 when full history is present (and stays reproducible without full history)', () => {
    const currentLock = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package-lock.json'), 'utf-8'));
    const hasBaseCommit =
      spawnSync('git', ['cat-file', '-e', `${BASE_S6_COMMIT}^{commit}`], { cwd: REPO_ROOT }).status === 0;
    if (hasBaseCommit) {
      const baseLock = JSON.parse(git(REPO_ROOT, ['show', `${BASE_S6_COMMIT}:package-lock.json`]));
      const res = diffPackageLockAllowedPaths(baseLock, currentLock, '0.2.0');
      expect(res.ok).toBe(true);
      expect(res.disallowedDiffs).toEqual([]);
      expect(res.versionMismatches).toEqual([]);
      expect(res.allowedDiffs).toHaveLength(12);
    } else {
      // Standalone extracted archive or shallow clone fallback: verify all 12 workspace version paths equal 0.2.0.
      const res = diffPackageLockAllowedPaths(currentLock, currentLock, '0.2.0');
      expect(res.ok).toBe(true);
      expect(res.disallowedDiffs).toEqual([]);
      expect(res.versionMismatches).toEqual([]);
    }
  });

  it('rejects committed lockfile/dependency drift masked by an uncommitted working-tree revert during --pack-dir (R1-001)', async () => {
    const { root, baseSha } = createReleaseRepoFixture();
    const lockPath = path.join(root, 'package-lock.json');
    const pkgPath = path.join(root, 'package.json');
    const bridgePkgPath = path.join(root, 'packages/bridge/package.json');
    const cleanLock = readFileSync(lockPath, 'utf-8');
    const cleanPkg = readFileSync(pkgPath, 'utf-8');
    const cleanBridgePkg = readFileSync(bridgePkgPath, 'utf-8');

    // Commit a disallowed external dep, internal @synodx/* dep mismatch, and 13th lockfile mutation to HEAD.
    const driftedLock = JSON.parse(cleanLock);
    driftedLock.packages['node_modules/evil-pkg'] = { version: '9.9.9' };
    writeJson(lockPath, driftedLock);
    const driftedPkg = JSON.parse(cleanPkg);
    driftedPkg.devDependencies.vitest = '^9.9.9';
    writeJson(pkgPath, driftedPkg);
    const driftedBridgePkg = JSON.parse(cleanBridgePkg);
    driftedBridgePkg.dependencies['@synodx/protocol'] = '0.1.0';
    delete driftedBridgePkg.dependencies['@synodx/notifier'];
    writeJson(bridgePkgPath, driftedBridgePkg);
    git(root, ['add', 'package-lock.json', 'package.json', 'packages/bridge/package.json']);
    git(root, ['commit', '-m', 'chore: committed drift']);

    // Mask the committed drift in the uncommitted working tree.
    writeFileSync(lockPath, cleanLock, 'utf-8');
    writeFileSync(pkgPath, cleanPkg, 'utf-8');
    writeFileSync(bridgePkgPath, cleanBridgePkg, 'utf-8');

    const packDir = makeTmpDir('synodx-pack-masked-drift-');
    const res = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      baseRef: baseSha,
      packDir,
      skipGovernance: true,
    });
    expect(res.ok).toBe(false);
    expect(res.pack?.ok).toBe(false);
    const codes = res.pack?.violations.map((v: { code: string }) => v.code) ?? [];
    expect(codes).toContain('extracted_lockfile_disallowed_diff');
    expect(codes).toContain('extracted_external_dependency_drift');
    expect(codes).toContain('extracted_internal_dependency_mismatch');
    expect(
      res.pack?.violations.some(
        (v: { code: string; dependency?: string; actual?: unknown }) =>
          v.code === 'extracted_internal_dependency_version_mismatch' &&
          v.dependency === '@synodx/notifier' &&
          v.actual === null,
      ),
    ).toBe(true);
  });

  it('rejects external dependency drift in package.json and deploy/Dockerfile SHA-256 drift', async () => {
    const { root, baseSha } = createReleaseRepoFixture();

    // Baseline fixture passes cleanly
    const clean = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      baseRef: baseSha,
      skipGovernance: true,
    });
    expect(clean.ok).toBe(true);

    // Mutate external devDependency in root package.json
    const pkgPath = path.join(root, 'package.json');
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8'));
    pkg.devDependencies.vitest = '^3.2.0';
    writeJson(pkgPath, pkg);
    const depDrift = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      baseRef: baseSha,
      skipGovernance: true,
    });
    expect(depDrift.ok).toBe(false);
    expect(depDrift.baseRefCheck?.violations.some((v: { code: string }) => v.code === 'external_dependency_drift')).toBe(
      true,
    );

    // Restore package.json and mutate deploy/Dockerfile by 1 byte
    pkg.devDependencies.vitest = '^3.1.1';
    writeJson(pkgPath, pkg);
    writeFileSync(
      path.join(root, 'deploy/Dockerfile'),
      'FROM node:24-alpine\nWORKDIR /app\n# drift\nCMD ["node", "packages/relay/dist/cli.js"]\n',
      'utf-8',
    );
    const dockerDrift = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      baseRef: baseSha,
      skipGovernance: true,
    });
    expect(dockerDrift.ok).toBe(false);
    expect(dockerDrift.baseRefCheck?.violations.some((v: { code: string }) => v.code === 'dockerfile_sha256_drift')).toBe(
      true,
    );
  });

  it('enforces Keep a Changelog 1.1.0 ordering and non-empty dated release section', () => {
    const root = makeTmpDir('synodx-changelog-');

    // Valid changelog passes
    writeFileSync(path.join(root, 'CHANGELOG.md'), validChangelog('0.2.0'), 'utf-8');
    const okRes = verifyChangelogForRelease(root, '0.2.0');
    expect(okRes.ok).toBe(true);
    expect(okRes.date).toBe('2026-12-28');
    expect(okRes.contentLines).toBeGreaterThanOrEqual(1);

    // Empty release section fails
    writeFileSync(
      path.join(root, 'CHANGELOG.md'),
      '# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-12-28\n\n### Added\n\n## [0.1.0] - 2026-12-27\n\n- Base.\n',
      'utf-8',
    );
    const emptyRes = verifyChangelogForRelease(root, '0.2.0');
    expect(emptyRes.ok).toBe(false);
    expect(emptyRes.violations.some((v: { code: string }) => v.code === 'changelog_empty_release_section')).toBe(true);

    // Missing section for target version fails
    expect(verifyChangelogForRelease(root, '0.3.0').violations.some(
      (v: { code: string }) => v.code === 'changelog_missing_release_section',
    )).toBe(true);

    // [Unreleased] not first fails
    writeFileSync(
      path.join(root, 'CHANGELOG.md'),
      '# Changelog\n\n## [0.2.0] - 2026-12-28\n\n### Added\n- Item.\n\n## [Unreleased]\n',
      'utf-8',
    );
    const orderRes = verifyChangelogForRelease(root, '0.2.0');
    expect(orderRes.ok).toBe(false);
    expect(orderRes.violations.some((v: { code: string }) => v.code === 'changelog_unreleased_not_first')).toBe(true);

    // Invalid calendar date fails
    writeFileSync(
      path.join(root, 'CHANGELOG.md'),
      '# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-02-30\n\n### Added\n- Item.\n',
      'utf-8',
    );
    const badDateRes = verifyChangelogForRelease(root, '0.2.0');
    expect(badDateRes.ok).toBe(false);
    expect(badDateRes.violations.some((v: { code: string }) => v.code === 'changelog_invalid_calendar_date')).toBe(true);
  });

  it('enforces --verify-git-tag against HEAD for both lightweight and annotated tags', async () => {
    const { root, baseSha } = createReleaseRepoFixture();

    // Missing tag fails
    const missingTag = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      verifyGitTag: true,
      skipGovernance: true,
    });
    expect(missingTag.ok).toBe(false);
    expect(missingTag.gitTag?.violations[0]?.code).toBe('git_tag_not_found');

    // Tag pointing to older commit fails
    git(root, ['tag', 'v0.2.0', baseSha]);
    const wrongCommit = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      verifyGitTag: true,
      skipGovernance: true,
    });
    expect(wrongCommit.ok).toBe(false);
    expect(wrongCommit.gitTag?.violations[0]?.code).toBe('git_tag_commit_mismatch');

    // Lightweight tag on HEAD passes
    git(root, ['tag', '-f', 'v0.2.0', 'HEAD']);
    const lightPass = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      verifyGitTag: true,
      skipGovernance: true,
    });
    expect(lightPass.ok).toBe(true);

    // Annotated tag on HEAD peels cleanly to HEAD and passes
    git(root, ['tag', '-d', 'v0.2.0']);
    git(root, ['tag', '-a', 'v0.2.0', '-m', 'Release v0.2.0', 'HEAD']);
    const annotatedPass = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      verifyGitTag: true,
      skipGovernance: true,
    });
    expect(annotatedPass.ok).toBe(true);
  });

  it('packs archive, release-manifest.json (published: false), SHA256SUMS, and verifies independent extraction & zero leakage', async () => {
    const { root, baseSha, headSha } = createReleaseRepoFixture();
    const packDir = makeTmpDir('synodx-release-pack-');

    const res = await runReleaseCheck({
      root,
      tag: 'v0.2.0',
      baseRef: baseSha,
      packDir,
      skipGovernance: true,
    });
    expect(res.ok).toBe(true);
    expect(res.pack?.ok).toBe(true);
    expect(existsSync(path.join(packDir, 'synodx-remote-v0.2.0.tar.gz'))).toBe(true);
    expect(existsSync(path.join(packDir, 'release-manifest.json'))).toBe(true);
    expect(existsSync(path.join(packDir, 'SHA256SUMS'))).toBe(true);

    const manifest = JSON.parse(readFileSync(path.join(packDir, 'release-manifest.json'), 'utf-8'));
    expect(manifest.version).toBe('0.2.0');
    expect(manifest.tag).toBe('v0.2.0');
    expect(manifest.commit_sha).toBe(headSha);
    expect(manifest.base_ref).toBe(baseSha);
    expect(manifest.published).toBe(false);
    expect(manifest.archive_file).toBe('synodx-remote-v0.2.0.tar.gz');
    expect(manifest.archive_bytes).toBeGreaterThan(0);
    expect(manifest.protocol_compat_matrix.protocol_package_version).toBe('0.2.0');

    const expectedDockerSha = createHash('sha256')
      .update(readFileSync(path.join(root, 'deploy/Dockerfile')))
      .digest('hex');
    expect(manifest.dockerfile_sha256).toBe(expectedDockerSha);

    const sums = readFileSync(path.join(packDir, 'SHA256SUMS'), 'utf-8');
    expect(sums).toContain(`${manifest.archive_sha256}  synodx-remote-v0.2.0.tar.gz`);
    expect(sums).toContain('  release-manifest.json');

    // Negative leakage test: committing coordination/ and .env must fail independent extraction verification
    mkdirSync(path.join(root, 'coordination'), { recursive: true });
    writeFileSync(path.join(root, 'coordination/plan.md'), 'internal only\n', 'utf-8');
    writeFileSync(path.join(root, '.env'), 'SECRET=leak\n', 'utf-8');
    git(root, ['add', 'coordination/plan.md', '.env']);
    git(root, ['commit', '-m', 'test: introduce leaked files']);

    const leakPackDir = makeTmpDir('synodx-release-leak-');
    const leakPack = packAndVerifyRelease({
      repoRoot: root,
      packDir: leakPackDir,
      tag: 'v0.2.0',
      version: '0.2.0',
      dockerfileSha256: expectedDockerSha,
    });
    expect(leakPack.ok).toBe(false);
    const leakViolation = leakPack.violations.find(
      (v: { code: string }) => v.code === 'extracted_archive_leakage',
    ) as { entries: string[] } | undefined;
    expect(leakViolation).toBeDefined();
    expect(leakViolation!.entries).toContain('.env');
    expect(leakViolation!.entries).toContain('coordination');
  });

  it('extracts and executes the exact workflow_dispatch version-derivation & manifest check from .github/workflows/release.yml', () => {
    const workflow = readFileSync(RELEASE_WORKFLOW, 'utf-8');

    // Workflow structural invariants
    expect(workflow).toMatch(/^\s*fetch-depth:\s*0\s*$/m);
    expect(workflow).toContain("- 'v*.*.*'");
    expect(workflow).toContain('workflow_dispatch:');
    expect(workflow).toContain('actions/upload-artifact@v4');
    expect(workflow).toContain('name: release-artifacts');
    expect(workflow).toContain('actions: write');
    expect(workflow).toContain('git rev-parse "${GITHUB_SHA}^{commit}"');
    expect(workflow).toContain('--verify-git-tag');
    expect(workflow).not.toMatch(/\bnpm\s+publish\b/);
    expect(workflow).not.toMatch(/\bgh\s+release\s+create\b/);

    // Extract the EXACT workflow_dispatch version-derivation line and release-check command
    const pkgVersionLine = /PKG_VERSION="\$\(node -p '([^']+)'\)"/.exec(workflow);
    expect(pkgVersionLine).not.toBeNull();
    const nodeExpr = pkgVersionLine![1]!;
    expect(nodeExpr).toBe('require("./package.json").version');

    const dispatchCmdMatch =
      /node scripts\/release-check\.mjs --tag "v\$\{PKG_VERSION\}" --base-ref ([0-9a-f]{40}) --pack-dir release-dist/.exec(
        workflow,
      );
    expect(dispatchCmdMatch).not.toBeNull();
    expect(dispatchCmdMatch![1]).toBe(BASE_S6_COMMIT);

    const manifestCheckMatch = /node -e "([^"]+release-manifest\.json[^"]+)"/.exec(workflow);
    expect(manifestCheckMatch).not.toBeNull();
    const manifestCheckScript = manifestCheckMatch![1]!;

    // Execute the exact extracted commands against a disposable git repo fixture
    const { root, baseSha, headSha } = createReleaseRepoFixture();
    const packDir = path.join(root, 'release-dist');

    const derived = spawnSync(process.execPath, ['-p', nodeExpr], {
      cwd: root,
      encoding: 'utf-8',
    });
    expect(derived.status).toBe(0);
    const pkgVersion = derived.stdout.trim();
    expect(pkgVersion).toBe('0.2.0');

    const releaseRun = spawnSync(
      process.execPath,
      [
        RELEASE_SCRIPT,
        '--tag',
        `v${pkgVersion}`,
        '--base-ref',
        baseSha,
        '--pack-dir',
        packDir,
        '--root',
        root,
        '--skip-governance',
      ],
      { cwd: root, encoding: 'utf-8' },
    );
    expect(releaseRun.status, releaseRun.stdout + releaseRun.stderr).toBe(0);
    expect(releaseRun.stdout).toContain('[release-check] PASS (tag=v0.2.0, version=0.2.0');

    // Verify commit SHA binding on workflow_dispatch AND peeled annotated tag SHA
    git(root, ['tag', '-a', 'v0.2.0', '-m', 'Release v0.2.0']);
    const annotatedTagSha = git(root, ['rev-parse', 'refs/tags/v0.2.0']);
    const peeledCommitSha = git(root, ['rev-parse', `${annotatedTagSha}^{commit}`]);
    expect(peeledCommitSha).toBe(headSha);

    for (const expectedSha of [headSha, peeledCommitSha]) {
      const manifestRun = spawnSync(process.execPath, ['-e', manifestCheckScript], {
        cwd: root,
        encoding: 'utf-8',
        env: { ...process.env, GITHUB_SHA: annotatedTagSha, EXPECTED_SHA: expectedSha },
      });
      expect(manifestRun.status, manifestRun.stdout + manifestRun.stderr).toBe(0);
      expect(manifestRun.stdout).toContain(`v0.2.0 ${headSha} published=false`);
    }

    // On POSIX (Linux CI), also execute the exact Bash command verbatim with shell variable substitution
    if (process.platform !== 'win32') {
      const bashPackDir = makeTmpDir('synodx-bash-dispatch-');
      const bashCmd = [
        'set -euo pipefail',
        `PKG_VERSION="$(node -p '${nodeExpr}')"`,
        `node "${RELEASE_SCRIPT}" --tag "v\${PKG_VERSION}" --base-ref "${baseSha}" --pack-dir "${bashPackDir}" --root "${root}" --skip-governance`,
      ].join('\n');
      const bashRes = spawnSync('bash', ['-c', bashCmd], { cwd: root, encoding: 'utf-8' });
      expect(bashRes.status, bashRes.stdout + bashRes.stderr).toBe(0);
      expect(bashRes.stdout).toContain('[release-check] PASS (tag=v0.2.0, version=0.2.0');
    }
  });

  it('parses CLI arguments cleanly and rejects unknown flags', () => {
    const parsed = parseReleaseCliArgs([
      '--tag',
      'v0.2.0',
      '--base-ref=9ad5945151bdbce1c19d6d5a42cb4b8a2c7947ee',
      '--verify-git-tag',
      '--pack-dir',
      'release-dist',
      '--json',
    ]);
    expect(parsed.tag).toBe('v0.2.0');
    expect(parsed.baseRef).toBe(BASE_S6_COMMIT);
    expect(parsed.verifyGitTag).toBe(true);
    expect(parsed.packDir).toBe('release-dist');
    expect(parsed.json).toBe(true);
    expect(() => parseReleaseCliArgs(['--unknown-flag'])).toThrow('unknown_arg:--unknown-flag');
  });
});
