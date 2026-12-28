import { describe, expect, it } from 'vitest';
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertProtocolNoNodeImports,
  collectTransitiveUpstream,
  computeAffectedPlan,
  discoverScriptTests,
  parseCliArgs,
  WORKSPACE_META,
} from './test-affected.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLEAN = { assumeMissingDist: true, repoRoot: REPO_ROOT };
const ALL_PACKAGES = ['protocol', 'notifier', 'relay', 'bridge', 'pwa'];
const ALL_TEST_DIRS = ALL_PACKAGES.map((pkg) => WORKSPACE_META[pkg].testTarget);
const DISCOVERED_SCRIPT_TESTS = discoverScriptTests(REPO_ROOT);
const EXPECTED_SCRIPT_TESTS = readdirSync(path.join(REPO_ROOT, 'scripts'))
  .filter((f) => f.endsWith('.test.ts'))
  .sort()
  .map((f) => `scripts/${f}`);

describe('incremental affected test planner (scripts/test-affected.mjs)', () => {
  it('fans out protocol changes to all 5 workspaces in topological order', () => {
    const plan = computeAffectedPlan(['packages/protocol/src/pairing.ts'], CLEAN);
    expect(plan.affectedPackages).toEqual(ALL_PACKAGES);
    expect(plan.buildPackages).toEqual(ALL_PACKAGES);
    expect(plan.checkProtocolPurity).toBe(true);
    expect(plan.testTargets).toEqual(ALL_TEST_DIRS);
  });

  it('fans out notifier and relay changes to bridge and pwa', () => {
    const notifierPlan = computeAffectedPlan(['packages/notifier/src/feishu.ts'], CLEAN);
    expect(notifierPlan.affectedPackages).toEqual(['notifier', 'bridge', 'pwa']);
    expect(notifierPlan.buildPackages).toEqual(ALL_PACKAGES);
    expect(notifierPlan.checkProtocolPurity).toBe(false);

    const relayPlan = computeAffectedPlan(['packages/relay/src/server.ts'], CLEAN);
    expect(relayPlan.affectedPackages).toEqual(['relay', 'bridge', 'pwa']);
    expect(relayPlan.buildPackages).toEqual(ALL_PACKAGES);
  });

  it('scopes pwa-only changes to pwa while pulling full transitive upstream dist', () => {
    const plan = computeAffectedPlan(['packages/pwa/src/App.tsx'], CLEAN);
    expect(plan.affectedPackages).toEqual(['pwa']);
    expect(plan.buildPackages).toEqual(ALL_PACKAGES);
    expect(plan.typecheckPackages).toEqual(['pwa']);
    expect(plan.testTargets).toEqual(['packages/pwa/src']);
  });

  it('computes transitive upstream closure in TOPO_ORDER', () => {
    expect(collectTransitiveUpstream(['pwa'])).toEqual(['protocol', 'notifier', 'relay', 'bridge']);
    expect(collectTransitiveUpstream(['relay', 'bridge', 'pwa'])).toEqual([
      'protocol',
      'notifier',
      'relay',
      'bridge',
    ]);
    expect(collectTransitiveUpstream([])).toEqual([]);
  });

  it('triggers all packages and auto-discovered script tests on root config or workflow edits', () => {
    for (const trigger of ['package.json', 'vitest.config.ts', '.github/workflows/ci.yml', '.githooks/pre-commit']) {
      const plan = computeAffectedPlan([trigger], CLEAN);
      expect(plan.runAll).toBe(true);
      expect(plan.affectedPackages).toEqual(ALL_PACKAGES);
      expect(plan.buildPackages).toEqual(ALL_PACKAGES);
      expect(plan.testTargets).toEqual([...ALL_TEST_DIRS, ...EXPECTED_SCRIPT_TESTS]);
      expect(new Set(plan.testTargets).size).toBe(plan.testTargets.length);
    }
  });

  it('skips package tests on docs-only changes while enabling governance check', () => {
    const plan = computeAffectedPlan(['docs/architecture.md', 'README.md'], CLEAN);
    expect(plan.affectedPackages).toEqual([]);
    expect(plan.buildPackages).toEqual([]);
    expect(plan.testTargets).toEqual([]);
    expect(plan.checkGovernance).toBe(true);
  });

  it('parses CLI flags and rejects unknown flags cleanly', () => {
    expect(parseCliArgs(['--staged', '--dry-run'])).toMatchObject({ staged: true, dryRun: true, base: null });
    expect(parseCliArgs(['--base', 'origin/main', '--json'])).toMatchObject({ base: 'origin/main', json: true });
    expect(parseCliArgs(['--base=HEAD~1'])).toMatchObject({ base: 'HEAD~1' });
    expect(() => parseCliArgs(['--base'])).toThrow('missing_base_ref');
    expect(() => parseCliArgs(['--bogus'])).toThrow('unknown_arg:--bogus');
  });

  it('enforces zero node:* imports in @synodx/protocol production sources', () => {
    expect(() => assertProtocolNoNodeImports(REPO_ROOT)).not.toThrow();
  });

  it('re-exports S5 metrics and rate-limiter APIs from @synodx/relay entrypoint', () => {
    const indexSource = readFileSync(path.join(REPO_ROOT, 'packages/relay/src/index.ts'), 'utf-8');
    for (const mod of ['metrics.js', 'rateLimiter.js', 'ringBuffer.js', 'server.js', 'staticPwa.js', 'wecomEgress.js']) {
      expect(indexSource).toContain(`export * from './${mod}';`);
    }
  });
});

describe('S5 clean-checkout incremental plans (assumeMissingDist: true)', () => {
  it('deploy-only changes select deploy-templates test plus protocol dist without runAll', () => {
    for (const file of ['deploy/.env.example', 'deploy/docker-compose.relay.yml']) {
      const plan = computeAffectedPlan([file], CLEAN);
      expect(plan.runAll).toBe(false);
      expect(plan.affectedPackages).toEqual([]);
      expect(plan.checkGovernance).toBe(true);
      expect(plan.testTargets).toEqual(['scripts/deploy-templates.test.ts']);
      expect(plan.buildPackages).toEqual(['protocol']);
    }

    const tempRoot = mkdtempSync(path.join(tmpdir(), 'synodx-planner-'));
    try {
      const protocolDist = path.join(tempRoot, WORKSPACE_META.protocol.distEntry);
      mkdirSync(path.dirname(protocolDist), { recursive: true });
      writeFileSync(protocolDist, 'export {};\n');
      const withDist = computeAffectedPlan(['deploy/.env.example'], {
        assumeMissingDist: false,
        repoRoot: tempRoot,
      });
      expect(withDist.buildPackages).toEqual([]);
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it('scripts-only changes auto-discover every scripts/*.test.ts and protocol dist', () => {
    const plan = computeAffectedPlan(['scripts/live-e2e.mjs'], CLEAN);
    expect(plan.runAll).toBe(false);
    expect(plan.affectedPackages).toEqual([]);
    expect(plan.checkGovernance).toBe(true);
    expect(DISCOVERED_SCRIPT_TESTS).toEqual(EXPECTED_SCRIPT_TESTS);
    expect(plan.testTargets).toEqual(EXPECTED_SCRIPT_TESTS);
    expect(plan.buildPackages).toEqual(['protocol']);
  });

  it('dynamically discovers all scripts/*.test.ts in a controlled fixture and excludes non-test files', () => {
    const fixtureRoot = mkdtempSync(path.join(tmpdir(), 'synodx-scripts-fixture-'));
    try {
      const scriptsDir = path.join(fixtureRoot, 'scripts');
      mkdirSync(scriptsDir, { recursive: true });
      for (const name of [
        'z-extra.test.ts',
        'a-first.test.ts',
        'deploy-templates.test.ts',
        'helper.mjs',
        'README.md',
      ]) {
        writeFileSync(path.join(scriptsDir, name), 'export {};\n');
      }
      const fixtureOpts = { assumeMissingDist: true, repoRoot: fixtureRoot };
      const expected = [
        'scripts/a-first.test.ts',
        'scripts/deploy-templates.test.ts',
        'scripts/z-extra.test.ts',
      ];

      expect(discoverScriptTests(fixtureRoot)).toEqual(expected);

      const scriptsPlan = computeAffectedPlan(['scripts/live-e2e.mjs'], fixtureOpts);
      expect(scriptsPlan.testTargets).toEqual(expected);
      expect(scriptsPlan.testTargets).not.toContain('scripts/helper.mjs');
      expect(scriptsPlan.testTargets).not.toContain('scripts/README.md');

      const deployPlan = computeAffectedPlan(['deploy/.env.example'], fixtureOpts);
      expect(deployPlan.testTargets).toEqual(['scripts/deploy-templates.test.ts']);
      expect(deployPlan.buildPackages).toEqual(['protocol']);
    } finally {
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });

  it('relay-only changes fan out to bridge and pwa with full upstream build closure', () => {
    const plan = computeAffectedPlan(['packages/relay/src/server.ts'], CLEAN);
    expect(plan.runAll).toBe(false);
    expect(plan.affectedPackages).toEqual(['relay', 'bridge', 'pwa']);
    expect(plan.buildPackages).toEqual(ALL_PACKAGES);
    expect(plan.testTargets).toEqual([
      'packages/relay/src',
      'packages/bridge/src',
      'packages/pwa/src',
    ]);
  });

  it('bridge-only changes fan out to pwa with full upstream build closure', () => {
    const plan = computeAffectedPlan(['packages/bridge/src/bridge.ts'], CLEAN);
    expect(plan.runAll).toBe(false);
    expect(plan.affectedPackages).toEqual(['bridge', 'pwa']);
    expect(plan.buildPackages).toEqual(ALL_PACKAGES);
    expect(plan.testTargets).toEqual(['packages/bridge/src', 'packages/pwa/src']);
  });

  it('pwa-only changes build transitive upstream including notifier', () => {
    const plan = computeAffectedPlan(['packages/pwa/src/App.tsx'], CLEAN);
    expect(plan.runAll).toBe(false);
    expect(plan.affectedPackages).toEqual(['pwa']);
    expect(plan.buildPackages).toEqual(['protocol', 'notifier', 'relay', 'bridge', 'pwa']);
    expect(plan.testTargets).toEqual(['packages/pwa/src']);
  });

  it('full-candidate changes run all workspace and script tests in deterministic order', () => {
    const viaPackage = computeAffectedPlan(['package.json'], CLEAN);
    expect(viaPackage.runAll).toBe(true);
    expect(viaPackage.affectedPackages).toEqual(ALL_PACKAGES);
    expect(viaPackage.buildPackages).toEqual(ALL_PACKAGES);
    expect(viaPackage.testTargets).toEqual([...ALL_TEST_DIRS, ...EXPECTED_SCRIPT_TESTS]);

    const viaForceAll = computeAffectedPlan([], { ...CLEAN, forceAll: true });
    expect(viaForceAll.runAll).toBe(true);
    expect(viaForceAll.affectedPackages).toEqual(ALL_PACKAGES);
    expect(viaForceAll.buildPackages).toEqual(ALL_PACKAGES);
    expect(viaForceAll.testTargets).toEqual([...ALL_TEST_DIRS, ...EXPECTED_SCRIPT_TESTS]);
    expect(new Set(viaForceAll.testTargets).size).toBe(viaForceAll.testTargets.length);
  });
});
