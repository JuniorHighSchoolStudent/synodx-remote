import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  auditChangelog,
  auditCodeDocBindings,
  auditDocHygiene,
  auditFunctionSizes,
  auditMarkdownLinks,
  auditRoadmapDag,
  refreshCodeDocBindings,
  runGovernanceAudit,
} from './check-governance.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmpDirs: string[] = [];

function makeTmpRepo(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'synodx-remote-gov-'));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('state & doc governance checker (scripts/check-governance.mjs)', () => {
  it('passes full governance audit on the live synodx-remote repository', () => {
    const report = runGovernanceAudit(REPO_ROOT);
    expect(report.ok).toBe(true);
    expect(report.roadmap.ok).toBe(true);
    expect(report.changelog.ok).toBe(true);
    expect(report.hygiene.ok).toBe(true);
    expect(report.links.ok).toBe(true);
    expect(report.bindings.ok).toBe(true);
    expect(report.codeGovernance.ok).toBe(true);
  });

  it('rejects roadmap DAG cycles, unknown dependencies, and archived items depending on active items', () => {
    const root = makeTmpRepo();
    mkdirSync(path.join(root, 'docs'), { recursive: true });
    writeFileSync(
      path.join(root, 'docs/roadmap-archive.md'),
      [
        '| `roadmap_item_id` | `work_ref` | `coverage` | `depends_on` | `requirement` |',
        '|---|---|---|---|---|',
        '| `S0` | `slice-s0` | `full_item` | `S1` | archived wrongly depends on active |',
      ].join('\n'),
    );
    writeFileSync(
      path.join(root, 'docs/roadmap.md'),
      [
        '| `roadmap_item_id` | `work_ref` | `coverage` | `depends_on` | `requirement` |',
        '|---|---|---|---|---|',
        '| `S1` | `slice-s1` | `full_item` | `S2` | cycle part 1 |',
        '| `S2` | `slice-s2` | `full_item` | `S1, MISSING` | cycle part 2 |',
      ].join('\n'),
    );
    const res = auditRoadmapDag(root, {
      active_path: 'docs/roadmap.md',
      archive_path: 'docs/roadmap-archive.md',
    });
    expect(res.ok).toBe(false);
    const codes = res.violations.map((v: { code: string }) => v.code);
    expect(codes).toContain('archived_item_depends_on_active');
    expect(codes).toContain('unknown_roadmap_dependency');
    expect(codes).toContain('roadmap_dag_cycle_detected');
  });

  it('enforces Keep a Changelog 1.1.0 ordering and allowed sections', () => {
    const root = makeTmpRepo();
    writeFileSync(
      path.join(root, 'CHANGELOG.md'),
      [
        '# Changelog',
        '## [0.1.0] - 2026-12-20',
        '### BogusType',
        '- bad section',
        '## [0.2.0] - 2026-12-27',
        '### Added',
        '- out of order date',
        '## [Unreleased]',
      ].join('\n'),
    );
    const res = auditChangelog(root, {
      'CHANGELOG.md': {
        require_unreleased: true,
        require_dated_section: true,
        require_reverse_chronological: true,
        allowed_change_types: ['Added', 'Changed', 'Fixed'],
      },
    });
    expect(res.ok).toBe(false);
    const codes = res.violations.map((v: { code: string }) => v.code);
    expect(codes).toContain('changelog_invalid_change_type');
    expect(codes).toContain('changelog_date_order_violation');
    expect(codes).toContain('changelog_unreleased_not_first');
  });

  it('detects broken markdown links/anchors, forbidden terms, and frontmatter drift', () => {
    const root = makeTmpRepo();
    mkdirSync(path.join(root, 'docs'), { recursive: true });
    writeFileSync(
      path.join(root, 'docs/sample.md'),
      '---\nstatus: draft\n---\n# Title\nSee [missing](nope.md) and [bad anchor](#nonexistent) and agent-coop.\n',
    );
    const links = auditMarkdownLinks(root, ['docs/sample.md']);
    expect(links.ok).toBe(false);
    expect(links.violations.map((v: { code: string }) => v.code)).toEqual([
      'missing_link_target',
      'missing_link_anchor',
    ]);

    const hygiene = auditDocHygiene(root, {
      forbidden_terms_by_path: { 'docs/sample.md': ['agent-coop'] },
      frontmatter_requirements: { 'docs/sample.md': { status: 'active' } },
      doc_size_limits_by_path: { 'docs/sample.md': { max_bytes: 10 } },
    });
    expect(hygiene.ok).toBe(false);
    const hCodes = hygiene.violations.map((v: { code: string }) => v.code);
    expect(hCodes).toContain('unrelated_scope_term_detected');
    expect(hCodes).toContain('frontmatter_drift_detected');
    expect(hCodes).toContain('doc_max_bytes_exceeded');
  });

  it('refreshes and verifies doc-code SHA-256 bindings and catches drift', () => {
    const root = makeTmpRepo();
    mkdirSync(path.join(root, '.synodx'), { recursive: true });
    mkdirSync(path.join(root, 'src'), { recursive: true });
    writeFileSync(path.join(root, 'README.md'), '# App\n\n## Guide\n');
    writeFileSync(path.join(root, 'src/a.ts'), 'export const x = 1;\n');
    writeFileSync(
      path.join(root, '.synodx/doc-code-bindings.json'),
      JSON.stringify({
        schema: 'governed-doc-code-bindings/1',
        documents: [
          {
            doc_slot: 'readme',
            path: 'README.md',
            owner_role: 'owner',
            required_headings: ['Guide'],
            doc_sha256: 'deadbeef',
            bound_code_paths: ['src/a.ts'],
            bound_code_digest: 'deadbeef',
          },
        ],
      }),
    );
    refreshCodeDocBindings(root, '.synodx/doc-code-bindings.json');
    expect(auditCodeDocBindings(root, '.synodx/doc-code-bindings.json').ok).toBe(true);

    writeFileSync(path.join(root, 'src/a.ts'), 'export const x = 2;\n');
    const drifted = auditCodeDocBindings(root, '.synodx/doc-code-bindings.json');
    expect(drifted.ok).toBe(false);
    expect(drifted.violations[0]?.code).toBe('stale_doc_for_code_change');
  });

  it('enforces the 100-line function limit while honoring explicit legacy caps', () => {
    const root = makeTmpRepo();
    mkdirSync(path.join(root, 'packages/demo/src'), { recursive: true });
    const body = Array.from({ length: 105 }, (_, i) => `  const v${i} = ${i};`).join('\n');
    writeFileSync(
      path.join(root, 'packages/demo/src/big.ts'),
      `export function tooLong() {\n${body}\n  return v0;\n}\n`,
    );
    const failed = auditFunctionSizes(root, { max_function_lines: 100, source_roots: ['packages'] });
    expect(failed.ok).toBe(false);
    expect(failed.violations[0]?.name).toBe('tooLong');

    const capped = auditFunctionSizes(root, {
      max_function_lines: 100,
      source_roots: ['packages'],
      legacy_function_caps: { 'packages/demo/src/big.ts#tooLong': 108 },
    });
    expect(capped.ok).toBe(true);
  });
});
