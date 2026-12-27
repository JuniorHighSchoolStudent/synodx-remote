import type { RpcRequestEnvelope, RpcResponseEnvelope } from '@synodx/protocol';
import { RPC_SCHEMA } from '@synodx/protocol';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

export function assertLoopbackBaseUrl(rawUrl: string): URL {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('local_url_invalid_scheme');
  }
  if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error('local_url_must_be_loopback');
  }
  return parsed;
}

export function validateRpcApiPath(apiPath: string): string {
  if (typeof apiPath !== 'string' || !apiPath.startsWith('/api/v1/')) {
    throw new Error('rpc_path_not_allowed');
  }
  if (apiPath.includes('..') || apiPath.includes('\\') || apiPath.includes('://') || apiPath.includes('\0')) {
    throw new Error('rpc_path_not_allowed');
  }
  return apiPath;
}

export class LoopbackSynodxClient {
  private readonly baseUrl: URL;
  private readonly fetchImpl: typeof fetch;

  constructor(localBaseUrl: string, fetchFn?: typeof fetch) {
    this.baseUrl = assertLoopbackBaseUrl(localBaseUrl);
    this.fetchImpl = fetchFn ?? globalThis.fetch;
  }

  async executeRpc(req: RpcRequestEnvelope, deviceToken: string): Promise<RpcResponseEnvelope> {
    let safePath: string;
    try {
      safePath = validateRpcApiPath(req.path);
    } catch {
      return { schema: RPC_SCHEMA, kind: 'res', req_id: req.req_id, status: 403, body: { error: 'rpc_path_not_allowed' } };
    }
    const target = new URL(safePath, this.baseUrl);
    if (req.query) {
      for (const [k, v] of Object.entries(req.query)) {
        if (typeof v === 'string') target.searchParams.set(k, v);
      }
    }
    const headers: Record<string, string> = {
      Authorization: `Bearer ${deviceToken}`,
      Accept: 'application/json',
    };
    const init: RequestInit = { method: req.method, headers };
    if (req.method === 'POST') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(req.body ?? {});
    }
    try {
      const response = await this.fetchImpl(target.toString(), init);
      const text = await response.text();
      let parsed: unknown = null;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        parsed = { raw: text.slice(0, 1024) };
      }
      return { schema: RPC_SCHEMA, kind: 'res', req_id: req.req_id, status: response.status, body: parsed };
    } catch (err) {
      return {
        schema: RPC_SCHEMA,
        kind: 'res',
        req_id: req.req_id,
        status: 502,
        body: { error: 'local_synodx_unreachable', detail: err instanceof Error ? err.message : 'fetch_failed' },
      };
    }
  }
}
