import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import type { ServerResponse } from 'node:http';
import path from 'node:path';

const MIME_BY_EXT: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

function sendNotFound(res: ServerResponse): void {
  res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
  res.end(JSON.stringify({ error: 'not_found' }));
}

function resolveContainedFile(rootReal: string, relPath: string): { filePath: string; ext: string } | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(relPath);
  } catch {
    return null;
  }
  if (decoded.includes('\0') || decoded.includes('\\')) return null;
  const cleaned = decoded.replace(/^\/+/, '') || 'index.html';
  const candidate = path.resolve(rootReal, cleaned);
  if (candidate !== rootReal && !candidate.startsWith(rootReal + path.sep)) return null;
  try {
    const st = lstatSync(candidate);
    if (!st.isFile() || st.isSymbolicLink()) return null;
    const real = realpathSync(candidate);
    if (real !== rootReal && !real.startsWith(rootReal + path.sep)) return null;
    const ext = path.extname(real).toLowerCase();
    return MIME_BY_EXT[ext] ? { filePath: real, ext } : null;
  } catch {
    return null;
  }
}

export function serveStaticPwa(pwaDistDir: string | undefined, urlPath: string, res: ServerResponse): void {
  if (!pwaDistDir) {
    sendNotFound(res);
    return;
  }
  let rootReal: string;
  try {
    rootReal = realpathSync(pwaDistDir);
  } catch {
    sendNotFound(res);
    return;
  }
  const subPath = urlPath.replace(/^\/pwa\/?/, '');
  const resolved =
    resolveContainedFile(rootReal, subPath) ??
    (!path.extname(subPath) ? resolveContainedFile(rootReal, 'index.html') : null);
  if (!resolved) {
    sendNotFound(res);
    return;
  }
  const body = readFileSync(resolved.filePath);
  const immutable = resolved.filePath.includes(`${path.sep}assets${path.sep}`);
  res.writeHead(200, {
    'Content-Type': MIME_BY_EXT[resolved.ext]!,
    'Content-Length': String(body.byteLength),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': immutable ? 'public, max-age=31536000, immutable' : 'no-cache, no-store, must-revalidate',
  });
  res.end(body);
}
