#!/usr/bin/env node
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_ROOT = path.resolve(__dirname, '..');

export const TOPO_ORDER = ['protocol', 'notifier', 'relay', 'bridge', 'pwa'];

export const WORKSPACE_META = {
  protocol: {
    workspace: '@synodx/protocol',
    upstream: [],
    dependents: ['protocol', 'notifier', 'relay', 'bridge', 'pwa'],
    testTarget: 'packages/protocol/src',
    distEntry: 'packages/protocol/dist/index.js',
  },
  notifier: {
    workspace: '@synodx/notifier',
    upstream: ['protocol'],
    dependents: ['notifier', 'bridge', 'pwa'],
    testTarget: 'packages/notifier/src',
    distEntry: 'packages/notifier/dist/index.js',
  },
  relay: {
    workspace: '@synodx/relay',
    upstream: ['protocol'],
    dependents: ['relay', 'bridge', 'pwa'],
    testTarget: 'packages/relay/src',
    distEntry: 'packages/relay/dist/index.js',
  },
  bridge: {
    workspace: '@synodx/bridge',
    upstream: ['protocol', 'notifier', 'relay'],
    dependents: ['bridge', 'pwa'],
    testTarget: 'packages/bridge/src',
    distEntry: 'packages/bridge/dist/index.js',
  },
  pwa: {
    workspace: '@synodx/pwa',
    upstream: ['protocol', 'relay', 'bridge'],
    dependents: ['pwa'],
    testTarget: 'packages/pwa/src',
    distEntry: 'packages/pwa/dist/index.html',
  },
};

const FULL_TRIGGER_FILES = new Set([
  'package.json',
  'package-lock.json',
  'tsconfig.base.json',
  'vitest.config.ts',
]);

function normalizePath(filePath) {
  return String(filePath).replace(/\\/g, '/').replace(/^\.\//, '').trim();
}

export function collectTransitiveUpstream(packages) {
  const seen = new Set();
  const queue = [...packages];
  while (queue.length > 0) {
    const pkg = queue.shift();
    for (const up of WORKSPACE_META[pkg]?.upstream ?? []) {
      if (seen.has(up)) continue;
      seen.add(up);
      queue.push(up);
    }
  }
  return TOPO_ORDER.filter((pkg) => seen.has(pkg));
}

export function discoverScriptTests(repoRoot) {
  return readdirSync(path.join(repoRoot, 'scripts'))
    .filter((name) => name.endsWith('.test.ts'))
    .sort()
    .map((name) => `scripts/${name}`);
}

export function computeAffectedPlan(changedFiles, options = {}) {
  const normalized = [...new Set(changedFiles.map(normalizePath).filter(Boolean))];
  const affectedSet = new Set();
  const scriptTargets = new Set();
  const repoRoot = options.repoRoot ?? DEFAULT_ROOT;
  let runAll = Boolean(options.forceAll);
  let runScriptsTests = Boolean(options.forceAll);
  let checkGovernance = Boolean(options.forceAll);

  for (const file of normalized) {
    if (
      FULL_TRIGGER_FILES.has(file) ||
      file.startsWith('.github/workflows/') ||
      file.startsWith('.githooks/')
    ) {
      runAll = true;
      runScriptsTests = true;
      checkGovernance = true;
      break;
    }
    if (
      file === 'README.md' ||
      file === 'CHANGELOG.md' ||
      file.startsWith('docs/') ||
      file.startsWith('.synodx/')
    ) {
      checkGovernance = true;
      continue;
    }
    if (file.startsWith('deploy/')) {
      checkGovernance = true;
      scriptTargets.add('scripts/deploy-templates.test.ts');
      continue;
    }
    if (file.startsWith('scripts/')) {
      runScriptsTests = true;
      checkGovernance = true;
      if (file === 'scripts/test-affected.mjs') {
        runAll = true;
      }
      continue;
    }
    const pkgMatch = /^packages\/([^/]+)\//.exec(file);
    if (pkgMatch && Object.prototype.hasOwnProperty.call(WORKSPACE_META, pkgMatch[1])) {
      checkGovernance = true;
      for (const dep of WORKSPACE_META[pkgMatch[1]].dependents) {
        affectedSet.add(dep);
      }
    }
  }

  if (runAll) {
    for (const pkg of TOPO_ORDER) affectedSet.add(pkg);
  }

  const affectedPackages = TOPO_ORDER.filter((pkg) => affectedSet.has(pkg));
  const buildSet = new Set(affectedPackages);
  for (const up of collectTransitiveUpstream(affectedPackages)) {
    const distPath = path.join(repoRoot, WORKSPACE_META[up].distEntry);
    if (options.assumeMissingDist || !existsSync(distPath)) {
      buildSet.add(up);
    }
  }

  const testTargets = affectedPackages.map((pkg) => WORKSPACE_META[pkg].testTarget);
  if (runScriptsTests) {
    for (const target of discoverScriptTests(repoRoot)) scriptTargets.add(target);
  }
  if (scriptTargets.has('scripts/deploy-templates.test.ts')) {
    const protocolDist = path.join(repoRoot, WORKSPACE_META.protocol.distEntry);
    if (options.assumeMissingDist || !existsSync(protocolDist)) {
      buildSet.add('protocol');
    }
  }
  for (const target of [...scriptTargets].sort()) {
    if (!testTargets.includes(target)) testTargets.push(target);
  }

  const buildPackages = TOPO_ORDER.filter((pkg) => buildSet.has(pkg));
  return {
    changedFiles: normalized,
    runAll,
    affectedPackages,
    buildPackages,
    typecheckPackages: affectedPackages,
    testTargets,
    checkProtocolPurity: affectedPackages.includes('protocol'),
    checkGovernance,
  };
}

export function parseCliArgs(argv) {
  const opts = { staged: false, base: null, all: false, dryRun: false, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--staged') opts.staged = true;
    else if (arg === '--all') opts.all = true;
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--base') {
      const val = argv[i + 1];
      if (!val) throw new Error('missing_base_ref');
      opts.base = val;
      i += 1;
    } else if (arg.startsWith('--base=')) {
      opts.base = arg.slice('--base='.length);
    } else {
      throw new Error(`unknown_arg:${arg}`);
    }
  }
  return opts;
}

function runGit(repoRoot, args, allowFailure = false) {
  try {
    return execFileSync('git', args, { cwd: repoRoot, encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    if (allowFailure) return null;
    throw err;
  }
}

export function detectChangedFiles(repoRoot, opts) {
  if (opts.all) return { files: [], forceAll: true };
  if (opts.staged) {
    const out = runGit(repoRoot, ['diff', '--cached', '--name-only', '--diff-filter=ACMRD']);
    return { files: out.split(/\r?\n/).filter(Boolean), forceAll: false };
  }
  if (opts.base) {
    if (/^0+$/.test(opts.base)) return { files: [], forceAll: true };
    const threeDot = runGit(repoRoot, ['diff', '--name-only', '--diff-filter=ACMRD', `${opts.base}...HEAD`], true);
    if (threeDot !== null) {
      return { files: threeDot.split(/\r?\n/).filter(Boolean), forceAll: false };
    }
    const twoDot = runGit(repoRoot, ['diff', '--name-only', '--diff-filter=ACMRD', `${opts.base}..HEAD`], true);
    if (twoDot !== null) {
      return { files: twoDot.split(/\r?\n/).filter(Boolean), forceAll: false };
    }
    return { files: [], forceAll: true };
  }
  const status = runGit(repoRoot, ['status', '--porcelain=v1', '-uall']);
  const files = status
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => {
      const entry = line.slice(3).trim();
      const arrowIdx = entry.indexOf(' -> ');
      return arrowIdx >= 0 ? entry.slice(arrowIdx + 4) : entry;
    });
  return { files, forceAll: false };
}

export function assertProtocolNoNodeImports(repoRoot) {
  const dir = path.join(repoRoot, 'packages', 'protocol', 'src');
  const violations = [];
  for (const name of readdirSync(dir)) {
    if (!name.endsWith('.ts') || name.endsWith('.test.ts')) continue;
    const text = readFileSync(path.join(dir, name), 'utf-8');
    if (/\bfrom\s+['"]node:/.test(text) || /\bimport\s+['"]node:/.test(text)) {
      violations.push(`packages/protocol/src/${name}`);
    }
  }
  if (violations.length > 0) {
    throw new Error(`protocol_node_import_forbidden:${violations.join(',')}`);
  }
}

function runStep(repoRoot, command, args) {
  const isWin = process.platform === 'win32';
  const result = spawnSync(command, args, {
    cwd: repoRoot,
    stdio: 'inherit',
    shell: isWin && (command === 'npm' || command === 'npx'),
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

function runDiffCheck(repoRoot, opts) {
  if (opts.staged) {
    runStep(repoRoot, 'git', ['diff', '--cached', '--check']);
  } else if (opts.base && !/^0+$/.test(opts.base)) {
    const check = spawnSync('git', ['diff', '--check', `${opts.base}..HEAD`], { cwd: repoRoot, stdio: 'inherit' });
    if (check.status !== 0) process.exit(check.status ?? 1);
  } else {
    runStep(repoRoot, 'git', ['diff', '--check']);
  }
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const { files, forceAll } = detectChangedFiles(DEFAULT_ROOT, opts);
  const plan = computeAffectedPlan(files, { forceAll, repoRoot: DEFAULT_ROOT });

  if (opts.json || opts.dryRun) {
    console.log(JSON.stringify(plan, null, 2));
    if (opts.dryRun) return;
  }

  runDiffCheck(DEFAULT_ROOT, opts);

  if (plan.checkGovernance) {
    runStep(DEFAULT_ROOT, process.execPath, ['scripts/check-governance.mjs']);
  }

  if (plan.affectedPackages.length === 0 && plan.testTargets.length === 0) {
    console.log('[test-affected] No code packages affected; diff & governance checks passed.');
    return;
  }

  if (plan.checkProtocolPurity) {
    assertProtocolNoNodeImports(DEFAULT_ROOT);
    console.log('[test-affected] @synodx/protocol zero node:* import check passed.');
  }

  console.log(`[test-affected] Affected packages: ${plan.affectedPackages.join(', ') || '(scripts only)'}`);
  for (const pkg of plan.buildPackages) {
    runStep(DEFAULT_ROOT, 'npm', ['run', 'build', '-w', WORKSPACE_META[pkg].workspace]);
  }
  for (const pkg of plan.typecheckPackages) {
    runStep(DEFAULT_ROOT, 'npm', ['run', 'typecheck', '-w', WORKSPACE_META[pkg].workspace]);
  }
  if (plan.testTargets.length > 0) {
    runStep(DEFAULT_ROOT, 'npx', ['vitest', 'run', ...plan.testTargets]);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}
