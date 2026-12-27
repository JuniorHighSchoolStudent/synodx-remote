import { describe, expect, it } from 'vitest';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertProtocolNoNodeImports,
  computeAffectedPlan,
  parseCliArgs,
} from './test-affected.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

describe('incremental affected test planner (scripts/test-affected.mjs)', () => {
  it('fans out protocol changes to all 5 workspaces in topological order', () => {
    const plan = computeAffectedPlan(['packages/protocol/src/pairing.ts'], { assumeMissingDist: true });
    expect(plan.affectedPackages).toEqual(['protocol', 'notifier', 'relay', 'bridge', 'pwa']);
    expect(plan.buildPackages).toEqual(['protocol', 'notifier', 'relay', 'bridge', 'pwa']);
    expect(plan.checkProtocolPurity).toBe(true);
    expect(plan.testTargets).toHaveLength(5);
  });

  it('fans out notifier and relay changes to bridge without triggering pwa', () => {
    const notifierPlan = computeAffectedPlan(['packages/notifier/src/feishu.ts'], { assumeMissingDist: true });
    expect(notifierPlan.affectedPackages).toEqual(['notifier', 'bridge']);
    expect(notifierPlan.buildPackages).toEqual(['protocol', 'notifier', 'relay', 'bridge']);
    expect(notifierPlan.checkProtocolPurity).toBe(false);

    const relayPlan = computeAffectedPlan(['packages/relay/src/server.ts'], { assumeMissingDist: true });
    expect(relayPlan.affectedPackages).toEqual(['relay', 'bridge']);
    expect(relayPlan.buildPackages).toEqual(['protocol', 'notifier', 'relay', 'bridge']);
  });

  it('scopes pwa-only changes strictly to pwa while ensuring protocol dist if missing', () => {
    const plan = computeAffectedPlan(['packages/pwa/src/App.tsx'], { assumeMissingDist: true });
    expect(plan.affectedPackages).toEqual(['pwa']);
    expect(plan.buildPackages).toEqual(['protocol', 'pwa']);
    expect(plan.typecheckPackages).toEqual(['pwa']);
    expect(plan.testTargets).toEqual(['packages/pwa/src']);
  });

  it('triggers all packages and scripts tests on root config or workflow edits', () => {
    for (const trigger of ['package.json', 'vitest.config.ts', '.github/workflows/ci.yml', '.githooks/pre-commit']) {
      const plan = computeAffectedPlan([trigger], { assumeMissingDist: true });
      expect(plan.runAll).toBe(true);
      expect(plan.affectedPackages).toEqual(['protocol', 'notifier', 'relay', 'bridge', 'pwa']);
      expect(plan.testTargets).toContain('scripts/test-affected.test.ts');
    }
  });

  it('skips package tests on docs-only changes while enabling governance check', () => {
    const plan = computeAffectedPlan(['docs/architecture.md', 'README.md']);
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
});
