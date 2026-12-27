#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_ROOT = path.resolve(__dirname, '..');
const POLICY_REL = '.synodx/state-governance-policy.json';
const ROADMAP_COLS = ['roadmap_item_id', 'work_ref', 'coverage', 'depends_on', 'requirement'];
const DATED_SECTION_RE = /^\[[^\]]+\]\s+-\s+(\d{4}-\d{2}-\d{2})(?:\s+\[YANKED\])?$/;
const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

function sha256Buf(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export function lfSha256(filePath) {
  const raw = readFileSync(filePath);
  const lf = Buffer.from(raw.toString('utf-8').replace(/\r\n/g, '\n'), 'utf-8');
  return sha256Buf(lf);
}

export function computeCodeBindingDigest(repoRoot, relPaths) {
  if (!Array.isArray(relPaths) || relPaths.length === 0) {
    throw new Error('invalid_bound_code_paths');
  }
  const unique = [...new Set(relPaths)].sort();
  const entries = unique.map((rel) => {
    const abs = path.resolve(repoRoot, rel);
    if (!abs.startsWith(path.resolve(repoRoot) + path.sep) || !existsSync(abs)) {
      throw new Error(`missing_bound_code_path:${rel}`);
    }
    return [rel, sha256Buf(readFileSync(abs))];
  });
  return sha256Buf(Buffer.from(JSON.stringify(entries), 'utf-8'));
}

export function slugifyGfmHeading(heading) {
  const cleaned = String(heading)
    .replace(/`([^`]*)`/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/[*_~]/g, '')
    .trim()
    .toLowerCase();
  return cleaned
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .replace(/\s+/g, '-');
}

function unfencedLines(text) {
  const out = [];
  let fence = null;
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const open = /^( {0,3})(`{3,}|~{3,})/.exec(line);
    if (fence) {
      if (new RegExp(`^ {0,3}${fence[0]}{${fence.length},}[ \\t]*$`).test(line)) fence = null;
      continue;
    }
    if (open) {
      fence = open[2];
      continue;
    }
    out.push({ lineNo: i + 1, line });
  }
  return out;
}

export function extractMarkdownHeadingSlugs(text) {
  const slugs = new Set();
  const counts = new Map();
  for (const { line } of unfencedLines(text)) {
    const m = /^ {0,3}#{1,6}[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*$/.exec(line);
    if (!m) continue;
    const base = slugifyGfmHeading(m[1]);
    const prev = counts.get(base) ?? 0;
    counts.set(base, prev + 1);
    slugs.add(prev === 0 ? base : `${base}-${prev}`);
  }
  return slugs;
}

export function parseFrontmatter(text) {
  const norm = text.replace(/\r\n/g, '\n');
  if (!norm.startsWith('---\n')) return null;
  const lines = norm.split('\n');
  const map = {};
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line === '---') return map;
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    const idx = line.indexOf(':');
    if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return null;
}

function splitTableCells(line) {
  const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
  return trimmed.split('|').map((c) => c.trim());
}

function cleanCell(raw) {
  return raw.trim().replace(/^`+/, '').replace(/`+$/, '').trim();
}

export function parseRoadmapTable(text) {
  const lines = unfencedLines(text).map((x) => x.line);
  for (let i = 0; i < lines.length - 1; i += 1) {
    if (!lines[i].includes('|') || !lines[i + 1].includes('|')) continue;
    const headers = splitTableCells(lines[i]).map((h) => cleanCell(h).toLowerCase());
    if (headers.length !== ROADMAP_COLS.length) continue;
    if (!ROADMAP_COLS.every((c) => headers.includes(c))) continue;
    const sep = splitTableCells(lines[i + 1]);
    if (sep.length !== headers.length || !sep.every((c) => /^:?-{3,}:?$/.test(c))) continue;
    const idx = Object.fromEntries(ROADMAP_COLS.map((c) => [c, headers.indexOf(c)]));
    const rows = [];
    for (let j = i + 2; j < lines.length && lines[j].includes('|'); j += 1) {
      const cells = splitTableCells(lines[j]);
      if (cells.length !== headers.length) throw new Error('malformed_roadmap_row');
      const depRaw = cleanCell(cells[idx.depends_on]);
      const deps = !depRaw || depRaw === '—' || depRaw === '-' || depRaw.toLowerCase() === 'none'
        ? []
        : depRaw.split(',').map((d) => cleanCell(d)).filter(Boolean);
      rows.push({
        roadmap_item_id: cleanCell(cells[idx.roadmap_item_id]),
        work_ref: cleanCell(cells[idx.work_ref]),
        coverage: cleanCell(cells[idx.coverage]),
        depends_on: deps,
        requirement: cells[idx.requirement].trim(),
      });
    }
    return rows;
  }
  return null;
}

export function auditRoadmapDag(repoRoot, cfg) {
  const violations = [];
  const activePath = path.join(repoRoot, cfg.active_path);
  const archivePath = path.join(repoRoot, cfg.archive_path);
  if (!existsSync(activePath)) return { ok: false, violations: [{ code: 'missing_roadmap' }] };
  const activeRows = parseRoadmapTable(readFileSync(activePath, 'utf-8'));
  if (!activeRows || activeRows.length === 0) {
    return { ok: false, violations: [{ code: 'missing_roadmap_slice_table' }] };
  }
  const archiveRows = existsSync(archivePath)
    ? (parseRoadmapTable(readFileSync(archivePath, 'utf-8')) ?? [])
    : [];
  const combined = [...archiveRows, ...activeRows];
  const allowedCov = new Set(cfg.allowed_coverages ?? ['full_item', 'partial_item']);
  const seenIds = new Set();
  const seenRefs = new Set();
  const activeOnlyIds = new Set(activeRows.map((r) => r.roadmap_item_id));

  for (const row of combined) {
    if (!row.roadmap_item_id || !row.work_ref || !row.requirement) {
      violations.push({ code: 'invalid_roadmap_row', id: row.roadmap_item_id });
    }
    if (!allowedCov.has(row.coverage)) {
      violations.push({ code: 'invalid_roadmap_coverage', id: row.roadmap_item_id, coverage: row.coverage });
    }
    if (seenIds.has(row.roadmap_item_id) || seenRefs.has(row.work_ref)) {
      violations.push({ code: 'roadmap_identity_conflict', id: row.roadmap_item_id });
    }
    seenIds.add(row.roadmap_item_id);
    seenRefs.add(row.work_ref);
  }
  for (const row of archiveRows) {
    for (const dep of row.depends_on) {
      if (activeOnlyIds.has(dep)) {
        violations.push({ code: 'archived_item_depends_on_active', id: row.roadmap_item_id, dep });
      }
    }
  }
  checkDagCycles(combined, seenIds, violations);
  return { ok: violations.length === 0, activeCount: activeRows.length, archivedCount: archiveRows.length, violations };
}

function checkDagCycles(rows, validIds, violations) {
  const indeg = new Map(rows.map((r) => [r.roadmap_item_id, 0]));
  const adj = new Map(rows.map((r) => [r.roadmap_item_id, []]));
  for (const r of rows) {
    for (const dep of r.depends_on) {
      if (!validIds.has(dep)) {
        violations.push({ code: 'unknown_roadmap_dependency', id: r.roadmap_item_id, dep });
        continue;
      }
      adj.get(dep).push(r.roadmap_item_id);
      indeg.set(r.roadmap_item_id, (indeg.get(r.roadmap_item_id) ?? 0) + 1);
    }
  }
  const queue = [...indeg.entries()].filter(([, d]) => d === 0).map(([id]) => id);
  let visited = 0;
  while (queue.length > 0) {
    const cur = queue.shift();
    visited += 1;
    for (const nxt of adj.get(cur) ?? []) {
      indeg.set(nxt, indeg.get(nxt) - 1);
      if (indeg.get(nxt) === 0) queue.push(nxt);
    }
  }
  if (visited !== rows.length) violations.push({ code: 'roadmap_dag_cycle_detected' });
}

export function auditChangelog(repoRoot, reqByPath) {
  const violations = [];
  for (const [rel, req] of Object.entries(reqByPath ?? {})) {
    const abs = path.join(repoRoot, rel);
    if (!existsSync(abs)) {
      violations.push({ code: 'missing_changelog', path: rel });
      continue;
    }
    validateChangelogText(rel, readFileSync(abs, 'utf-8'), req, violations);
  }
  return { ok: violations.length === 0, violations };
}

function validateChangelogText(rel, text, req, violations) {
  const allowed = req.allowed_change_types ? new Set(req.allowed_change_types) : null;
  let unreleased = 0;
  let dated = 0;
  let prevDate = null;
  let inRelease = false;
  for (const { lineNo, line } of unfencedLines(text)) {
    const m = /^ {0,3}(#{1,3})[ \t]+(.+?)\s*$/.exec(line);
    if (!m) continue;
    const level = m[1].length;
    const title = m[2].trim();
    if (level === 1) inRelease = false;
    else if (level === 2) {
      if (title === '[Unreleased]') {
        unreleased += 1;
        if (unreleased > 1) violations.push({ code: 'changelog_duplicate_unreleased', path: rel, line: lineNo });
        if (dated > 0) violations.push({ code: 'changelog_unreleased_not_first', path: rel, line: lineNo });
        inRelease = true;
      } else if (title.startsWith('[')) {
        const dm = DATED_SECTION_RE.exec(title);
        if (!dm) {
          violations.push({ code: 'changelog_invalid_date', path: rel, line: lineNo, heading: title });
          inRelease = false;
        } else {
          dated += 1;
          inRelease = true;
          if (req.require_reverse_chronological && prevDate && dm[1] > prevDate) {
            violations.push({ code: 'changelog_date_order_violation', path: rel, line: lineNo, date: dm[1] });
          }
          prevDate = dm[1];
        }
      } else inRelease = false;
    } else if (level === 3 && inRelease && allowed && !allowed.has(title)) {
      violations.push({ code: 'changelog_invalid_change_type', path: rel, line: lineNo, heading: title });
    }
  }
  if (req.require_unreleased && unreleased === 0) violations.push({ code: 'changelog_missing_unreleased', path: rel });
  if (req.require_dated_section && dated === 0) violations.push({ code: 'changelog_missing_dated_section', path: rel });
}

export function auditDocHygiene(repoRoot, policy) {
  const violations = [];
  checkTerms(repoRoot, policy.forbidden_terms_by_path, 'unrelated_scope_term_detected', violations);
  checkTerms(repoRoot, policy.stale_phrases_by_path, 'stale_status_claim_detected', violations);
  checkFrontmatter(repoRoot, policy.frontmatter_requirements, violations);
  checkSizeLimits(repoRoot, policy.doc_size_limits_by_path, violations);
  return { ok: violations.length === 0, violations };
}

function checkTerms(repoRoot, map, code, violations) {
  for (const [rel, terms] of Object.entries(map ?? {})) {
    const abs = path.join(repoRoot, rel);
    if (!existsSync(abs)) continue;
    const lines = readFileSync(abs, 'utf-8').replace(/\r\n/g, '\n').split('\n');
    for (const term of terms) {
      lines.forEach((line, idx) => {
        if (line.includes(term)) violations.push({ code, path: rel, line: idx + 1, term });
      });
    }
  }
}

function checkFrontmatter(repoRoot, reqMap, violations) {
  for (const [rel, req] of Object.entries(reqMap ?? {})) {
    const abs = path.join(repoRoot, rel);
    if (!existsSync(abs)) {
      violations.push({ code: 'missing_governed_doc', path: rel });
      continue;
    }
    const fm = parseFrontmatter(readFileSync(abs, 'utf-8'));
    if (!fm) {
      violations.push({ code: 'frontmatter_drift_detected', path: rel, key: '*' });
      continue;
    }
    for (const [k, expected] of Object.entries(req)) {
      if (fm[k] !== expected) {
        violations.push({ code: 'frontmatter_drift_detected', path: rel, key: k, expected, actual: fm[k] ?? null });
      }
    }
  }
}

function checkSizeLimits(repoRoot, limitsMap, violations) {
  for (const [rel, limits] of Object.entries(limitsMap ?? {})) {
    const abs = path.join(repoRoot, rel);
    if (!existsSync(abs)) continue;
    const buf = readFileSync(abs);
    if (limits.max_bytes && buf.byteLength > limits.max_bytes) {
      violations.push({ code: 'doc_max_bytes_exceeded', path: rel, bytes: buf.byteLength, max: limits.max_bytes });
    }
    for (const { lineNo, line } of unfencedLines(buf.toString('utf-8'))) {
      if (limits.max_line_chars && line.length > limits.max_line_chars) {
        violations.push({ code: 'doc_max_line_chars_exceeded', path: rel, line: lineNo, chars: line.length });
      }
      if (limits.max_table_cell_chars && line.trim().startsWith('|') && line.includes('|')) {
        for (const cell of splitTableCells(line)) {
          if (cell.length > limits.max_table_cell_chars) {
            violations.push({ code: 'doc_table_cell_too_long', path: rel, line: lineNo, chars: cell.length });
          }
        }
      }
    }
  }
}

export function auditMarkdownLinks(repoRoot, relDocs) {
  const violations = [];
  const slugCache = new Map();
  const getSlugs = (abs) => {
    if (!slugCache.has(abs)) slugCache.set(abs, extractMarkdownHeadingSlugs(readFileSync(abs, 'utf-8')));
    return slugCache.get(abs);
  };
  for (const rel of relDocs) {
    const abs = path.join(repoRoot, rel);
    if (!existsSync(abs)) continue;
    for (const { lineNo, line } of unfencedLines(readFileSync(abs, 'utf-8'))) {
      const stripped = line.replace(/`[^`]*`/g, '');
      for (const m of stripped.matchAll(/(?<!!)\[[^\]]*\]\(([^)]+)\)/g)) {
        const raw = m[1].trim().replace(/^<|>$/g, '');
        if (!raw || SCHEME_RE.test(raw) || raw.startsWith('//')) continue;
        const [pathPart, frag = ''] = raw.split('#');
        const target = pathPart ? path.resolve(path.dirname(abs), decodeURIComponent(pathPart)) : abs;
        if (!existsSync(target)) {
          violations.push({ code: 'missing_link_target', path: rel, line: lineNo, target: raw });
          continue;
        }
        if (frag && target.endsWith('.md') && !getSlugs(target).has(decodeURIComponent(frag))) {
          violations.push({ code: 'missing_link_anchor', path: rel, line: lineNo, target: raw });
        }
      }
    }
  }
  return { ok: violations.length === 0, violations };
}

export function auditCodeDocBindings(repoRoot, bindingsRel) {
  const abs = path.join(repoRoot, bindingsRel);
  if (!existsSync(abs)) return { ok: false, violations: [{ code: 'missing_bindings_manifest' }] };
  const manifest = JSON.parse(readFileSync(abs, 'utf-8'));
  if (manifest.schema !== 'governed-doc-code-bindings/1' || !Array.isArray(manifest.documents)) {
    return { ok: false, violations: [{ code: 'invalid_bindings_manifest' }] };
  }
  const violations = [];
  for (const doc of manifest.documents) {
    const docAbs = path.join(repoRoot, doc.path);
    if (!existsSync(docAbs)) {
      violations.push({ code: 'missing_governed_doc', doc_slot: doc.doc_slot });
      continue;
    }
    if (lfSha256(docAbs) !== doc.doc_sha256) {
      violations.push({ code: 'doc_sha_drift', doc_slot: doc.doc_slot, path: doc.path });
    }
    const slugs = extractMarkdownHeadingSlugs(readFileSync(docAbs, 'utf-8'));
    for (const h of doc.required_headings ?? []) {
      if (!slugs.has(slugifyGfmHeading(h))) {
        violations.push({ code: 'missing_required_heading', doc_slot: doc.doc_slot, heading: h });
      }
    }
    try {
      const digest = computeCodeBindingDigest(repoRoot, doc.bound_code_paths);
      if (digest !== doc.bound_code_digest) {
        violations.push({ code: 'stale_doc_for_code_change', doc_slot: doc.doc_slot, path: doc.path });
      }
    } catch (err) {
      violations.push({ code: 'missing_bound_code_path', doc_slot: doc.doc_slot, detail: String(err.message) });
    }
  }
  return { ok: violations.length === 0, checked: manifest.documents.length, violations };
}

export function refreshCodeDocBindings(repoRoot, bindingsRel) {
  const abs = path.join(repoRoot, bindingsRel);
  const manifest = JSON.parse(readFileSync(abs, 'utf-8'));
  const updatedSlots = [];
  for (const doc of manifest.documents) {
    const nextDocSha = lfSha256(path.join(repoRoot, doc.path));
    const nextCodeDigest = computeCodeBindingDigest(repoRoot, doc.bound_code_paths);
    if (doc.doc_sha256 !== nextDocSha || doc.bound_code_digest !== nextCodeDigest) {
      updatedSlots.push(doc.doc_slot);
    }
    doc.doc_sha256 = nextDocSha;
    doc.bound_code_digest = nextCodeDigest;
  }
  writeFileSync(abs, `${JSON.stringify(manifest, null, 2)}\n`, 'utf-8');
  return { ok: true, bindingsPath: bindingsRel, updatedSlots, totalSlots: manifest.documents.length };
}

function collectSourceFiles(repoRoot, roots) {
  const out = [];
  const walk = (dir) => {
    if (!existsSync(dir)) return;
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!['node_modules', 'dist', '.git', 'coverage'].includes(ent.name)) walk(full);
      } else if (/\.(ts|tsx|mjs)$/.test(ent.name) && !ent.name.endsWith('.test.ts')) {
        out.push(full);
      }
    }
  };
  for (const r of roots ?? []) walk(path.join(repoRoot, r));
  return out;
}

export function auditFunctionSizes(repoRoot, cfg) {
  const maxLines = cfg?.max_function_lines ?? 100;
  const legacyCaps = cfg?.legacy_function_caps ?? {};
  const violations = [];
  for (const abs of collectSourceFiles(repoRoot, cfg?.source_roots ?? ['packages', 'scripts'])) {
    const rel = path.relative(repoRoot, abs).replace(/\\/g, '/');
    const src = readFileSync(abs, 'utf-8');
    const kind = abs.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
    const sf = ts.createSourceFile(abs, src, ts.ScriptTarget.Latest, true, kind);
    const visit = (node) => {
      if (
        ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)
        || ts.isFunctionExpression(node) || ts.isArrowFunction(node)
      ) {
        const startLine = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
        const endLine = sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1;
        const len = endLine - startLine + 1;
        let name = node.name ? node.name.getText(sf) : '<anonymous>';
        if (name === '<anonymous>' && ts.isVariableDeclaration(node.parent) && node.parent.name) {
          name = node.parent.name.getText(sf);
        }
        const cap = legacyCaps[`${rel}#${name}`] ?? maxLines;
        if (len > cap) {
          violations.push({ code: 'function_exceeds_line_limit', path: rel, name, line: startLine, lines: len, cap });
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return { ok: violations.length === 0, violations };
}

export function runGovernanceAudit(repoRoot = DEFAULT_ROOT, policyRel = POLICY_REL) {
  const policyAbs = path.join(repoRoot, policyRel);
  if (!existsSync(policyAbs)) {
    return { ok: false, error: 'missing_state_governance_policy', policyPath: policyRel };
  }
  const policy = JSON.parse(readFileSync(policyAbs, 'utf-8'));
  const roadmap = auditRoadmapDag(repoRoot, policy.roadmap);
  const changelog = auditChangelog(repoRoot, policy.changelog_requirements_by_path);
  const hygiene = auditDocHygiene(repoRoot, policy);
  const docPaths = [...new Set([
    'README.md',
    'CHANGELOG.md',
    ...Object.keys(policy.doc_size_limits_by_path ?? {}),
    ...Object.keys(policy.frontmatter_requirements ?? {}),
  ])].filter((p) => existsSync(path.join(repoRoot, p)) && statSync(path.join(repoRoot, p)).isFile());
  const links = auditMarkdownLinks(repoRoot, docPaths);
  const bindings = auditCodeDocBindings(repoRoot, policy.bindings_path);
  const codeGovernance = auditFunctionSizes(repoRoot, policy.code_governance);
  const ok = roadmap.ok && changelog.ok && hygiene.ok && links.ok && bindings.ok && codeGovernance.ok;
  return { ok, roadmap, changelog, hygiene, links, bindings, codeGovernance };
}

function main() {
  const argv = process.argv.slice(2);
  let repoRoot = DEFAULT_ROOT;
  let refresh = false;
  let asJson = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--refresh-bindings') refresh = true;
    else if (argv[i] === '--json') asJson = true;
    else if (argv[i] === '--root' && argv[i + 1]) {
      repoRoot = path.resolve(argv[i + 1]);
      i += 1;
    }
  }
  const policy = JSON.parse(readFileSync(path.join(repoRoot, POLICY_REL), 'utf-8'));
  if (refresh) {
    const res = refreshCodeDocBindings(repoRoot, policy.bindings_path);
    console.log(JSON.stringify(res, null, 2));
    return;
  }
  const report = runGovernanceAudit(repoRoot);
  if (asJson || !report.ok) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(
      `[check-governance] PASS (roadmap=${report.roadmap.archivedCount} archived + ${report.roadmap.activeCount} active, bindings=${report.bindings.checked}, functions=ok)`,
    );
  }
  if (!report.ok) process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}
