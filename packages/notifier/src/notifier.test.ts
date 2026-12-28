import { createCipheriv, createDecipheriv, createECDH, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, hkdfSync, randomBytes, verify, type KeyObject } from 'node:crypto';
import http from 'node:http';
import { describe, expect, it, vi } from 'vitest';
import {
  encodeWeComActionKey,
  fromBase64Url,
  toBase64Url,
} from '@synodx/protocol';
import {
  BoundedEventDeduper,
  buildFeishuCardActionToast,
  buildFeishuCardPayload,
  buildFeishuDataResponseFrame,
  buildFeishuPingFrame,
  buildFeishuPongFrame,
  buildVapidAuthHeader,
  decodeFeishuFrame,
  decryptWebPushPayload,
  deriveWeComEventId,
  encryptWebPushPayload,
  encryptWeComMessage,
  decryptWeComMessage,
  encodeFeishuFrame,
  extractFeishuServiceId,
  extractWeComXmlFields,
  FeishuAppNotifier,
  FeishuChunkAssembler,
  FeishuWebhookNotifier,
  generateVapidKeyPair,
  getFeishuHeader,
  NotificationDispatcher,
  parseFeishuBindingsJson,
  parseFeishuCardAction,
  parseFeishuCardCallback,
  parseFeishuWsEndpointResponse,
  parseWeComBindingsJson,
  parseWeComCardCallback,
  resolveSafePushTarget,
  validateVapidConfig,
  verifyAndDecryptWeComMessage,
  verifyWeComSignature,
  verifyWeComUrlChallenge,
  WeComNotifier,
  waitWithSignal,
  WebPushNotifier,
  type FeishuActionOutcome,
  type FeishuOpenIdBinding,
  type FeishuPbFrame,
  type NotifySummary,
  type WebPushActiveSubscription,
  type WebPushVapidKeyPair,
} from './index.js';

describe('@synodx/notifier', () => {
  it('sanitizes outbound Feishu and WeCom egress payloads and strips secrets/paths', async () => {
    const sent: Array<{ url: string; body: Record<string, unknown>; headers: Record<string, string> }> = [];
    const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      sent.push({
        url: String(input),
        body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
        headers: (init?.headers ?? {}) as Record<string, string>,
      });
      return new Response(JSON.stringify({ ok: true, code: 0 }), { status: 200 });
    }) as typeof fetch;

    const feishu = new FeishuWebhookNotifier({
      webhookUrl: 'https://open.feishu.cn/open-apis/bot/v2/hook/test',
      signingSecret: 'feishu-secret',
      pwaBaseUrl: 'https://example.com/synodx',
      fetchFn: mockFetch,
    });
    const wecom = new WeComNotifier({
      corpId: 'ww123',
      corpSecret: 'sec',
      agentId: 1000002,
      toUser: 'zhangsan',
      pwaBaseUrl: 'https://example.com/synodx',
      relayEgressUrl: 'https://example.com/synodx-relay/egress/wecom',
      relayAuthToken: 'relay-secret',
      fetchFn: mockFetch,
    });

    const dispatcher = new NotificationDispatcher([feishu, wecom]);
    const results = await dispatcher.dispatch({
      severity: 'action_required',
      project_id: 'synodx',
      title: '审批 C:\\secret\\key.pem',
      summary: '含敏感 sk-1234567890abcdef 需要确认',
      action_kind: 'turn_approval',
      target_id: 'turn-7',
      deep_link_fragment: '#/approvals/turn-7',
    });

    expect(results.every((r) => r.ok)).toBe(true);
    expect(sent).toHaveLength(2);
    const serialized = JSON.stringify(sent);
    expect(serialized).not.toContain('C:\\secret');
    expect(serialized).not.toContain('sk-1234567890abcdef');
    expect(sent[1]!.headers['X-Synodx-Relay-Auth']).toBe('Bearer relay-secret');
  });

  it('enforces Feishu open_id whitelist and rejects viewer or unmapped callers', () => {
    const bindings = [
      { openId: 'ou_owner', deviceId: 'dev-owner', role: 'owner' as const },
      { openId: 'ou_viewer', deviceId: 'dev-viewer', role: 'viewer' as const },
    ];
    const parsed = parseFeishuCardAction(
      { open_id: 'ou_owner', action: { value: { target_id: 'hlp-1', decision: 'approve', expected_revision: 5 } } },
      bindings,
    );
    expect(parsed.actorDeviceId).toBe('dev-owner');
    expect(parsed.expectedRevision).toBe(5);

    expect(() =>
      parseFeishuCardAction({ open_id: 'ou_stranger', action: { value: { target_id: 'hlp-1', decision: 'approve', expected_revision: 5 } } }, bindings),
    ).toThrow('feishu_open_id_unauthorized');
    expect(() =>
      parseFeishuCardAction({ open_id: 'ou_viewer', action: { value: { target_id: 'hlp-1', decision: 'approve', expected_revision: 5 } } }, bindings),
    ).toThrow('insufficient_device_role');
  });
});

interface RecordedCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}

function makeFetchRecorder(
  handler: (url: string, init?: RequestInit) => Response | Promise<Response>,
): { calls: RecordedCall[]; fetchImpl: typeof fetch } {
  const calls: RecordedCall[] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method ?? '',
      headers: (init?.headers ?? {}) as Record<string, string>,
      body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
    });
    return handler(String(input), init);
  }) as typeof fetch;
  return { calls, fetchImpl };
}

function helpSummary(overrides: Partial<NotifySummary> = {}): NotifySummary {
  return {
    severity: 'action_required',
    project_id: 'synodx',
    title: 'Help needed',
    summary: '含敏感 sk-1234567890abcdef 需要确认',
    action_kind: 'help_request',
    target_id: 'help:17',
    deep_link_fragment: '#/approvals/help-17',
    host_id: 'host-1',
    scope_project_id: 'proj:1',
    expected_revision: 17,
    ...overrides,
  };
}

function actionsOf(payload: Record<string, unknown>): Array<Record<string, unknown>> {
  const card = payload.card as { elements: Array<{ tag: string; actions?: Array<Record<string, unknown>> }> };
  return card.elements.find((el) => el.tag === 'action')?.actions ?? [];
}

const BINDINGS: readonly FeishuOpenIdBinding[] = [
  { openId: 'ou_owner', deviceId: 'dev-owner', role: 'owner' },
  { openId: 'ou_operator', deviceId: 'dev-operator', role: 'operator' },
  { openId: 'ou_viewer', deviceId: 'dev-viewer', role: 'viewer' },
];

describe('FeishuAppNotifier', () => {
  it('fetches/caches tenant_access_token and sends exact interactive card message', async () => {
    const { calls, fetchImpl } = makeFetchRecorder((url) => {
      if (url.endsWith('/open-apis/auth/v3/tenant_access_token/internal')) {
        return new Response(JSON.stringify({ code: 0, tenant_access_token: 't-SECRET-TOKEN', expire: 7200 }), { status: 200 });
      }
      return new Response(JSON.stringify({ code: 0 }), { status: 200 });
    });
    const notifier = new FeishuAppNotifier({
      appId: 'cli_test',
      appSecret: 'app-SECRET-value',
      receiveId: 'oc_chat_1',
      receiveIdType: 'chat_id',
      pwaBaseUrl: 'https://example.com/synodx',
      fetchImpl,
    });

    const r1 = await notifier.send(helpSummary());
    const r2 = await notifier.send(helpSummary());
    expect(r1).toEqual({ channel: 'feishu-app', ok: true });
    expect(r2).toEqual({ channel: 'feishu-app', ok: true });
    expect(calls).toHaveLength(3);

    expect(calls[0]).toMatchObject({
      url: 'https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal',
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: { app_id: 'cli_test', app_secret: 'app-SECRET-value' },
    });
    expect(calls[1]).toMatchObject({
      url: 'https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=chat_id',
      method: 'POST',
      headers: { Authorization: 'Bearer t-SECRET-TOKEN', 'Content-Type': 'application/json' },
    });
    expect(calls[2]!.url).toBe(calls[1]!.url);
    expect(calls[2]!.headers['Authorization']).toBe('Bearer t-SECRET-TOKEN');

    expect(calls[1]!.body.receive_id).toBe('oc_chat_1');
    expect(calls[1]!.body.msg_type).toBe('interactive');
    expect(typeof calls[1]!.body.content).toBe('string');
    const card = JSON.parse(String(calls[1]!.body.content)) as Record<string, unknown>;
    expect(card.msg_type).toBeUndefined();
    expect(card.card).toBeUndefined();
    expect((card.header as { title: { content: string } }).title.content).toBe('[SynodX · synodx] Help needed');

    const actions = actionsOf({ card });
    expect(actions).toHaveLength(3);
    expect(actions[0]).toMatchObject({
      tag: 'button',
      type: 'primary',
      value: { target_id: 'help:17', host_id: 'host-1', project_id: 'proj:1', decision: 'approve', expected_revision: 17 },
    });
    expect(actions[1]).toMatchObject({
      tag: 'button',
      type: 'danger',
      value: { target_id: 'help:17', host_id: 'host-1', project_id: 'proj:1', decision: 'reject', expected_revision: 17 },
    });
    expect(actions[2]).toMatchObject({ url: 'https://example.com/synodx/#/approvals/help-17' });
    expect(JSON.stringify(card)).not.toContain('sk-1234567890abcdef');
    expect(JSON.stringify([r1, r2])).not.toContain('app-SECRET-value');
    expect(JSON.stringify([r1, r2])).not.toContain('t-SECRET-TOKEN');
  });

  it('honors custom apiBaseUrl and receiveIdType encoding', async () => {
    const { calls, fetchImpl } = makeFetchRecorder(() => new Response(JSON.stringify({ code: 0, tenant_access_token: 'tok', expire: 7200 }), { status: 200 }));
    const notifier = new FeishuAppNotifier({
      appId: 'cli',
      appSecret: 'sec',
      receiveId: 'ou_owner',
      receiveIdType: 'open_id',
      pwaBaseUrl: 'https://example.com/',
      apiBaseUrl: 'https://feishu.example.com/api/',
      fetchImpl,
    });
    expect((await notifier.send(helpSummary())).ok).toBe(true);
    expect(calls[0]!.url).toBe('https://feishu.example.com/api/open-apis/auth/v3/tenant_access_token/internal');
    expect(calls[1]!.url).toBe('https://feishu.example.com/api/open-apis/im/v1/messages?receive_id_type=open_id');
  });

  it('never leaks appSecret or tenant_access_token in opaque errors', async () => {
    const cases: Array<{
      name: string;
      handler: (url: string) => Response | Promise<Response>;
      expected: string;
    }> = [
      {
        name: 'token http error',
        handler: (url) =>
          url.includes('tenant_access_token')
            ? new Response('app-SECRET-value t-SECRET-TOKEN', { status: 401 })
            : new Response(JSON.stringify({ code: 0 })),
        expected: 'feishu_token_http_401',
      },
      {
        name: 'token biz error',
        handler: (url) =>
          url.includes('tenant_access_token')
            ? new Response(JSON.stringify({ code: 99999, msg: 'app-SECRET-value' }), { status: 200 })
            : new Response(JSON.stringify({ code: 0 })),
        expected: 'feishu_token_error_99999',
      },
      {
        name: 'message http error',
        handler: (url) =>
          url.includes('tenant_access_token')
            ? new Response(JSON.stringify({ code: 0, tenant_access_token: 't-SECRET-TOKEN', expire: 7200 }))
            : new Response('t-SECRET-TOKEN', { status: 500 }),
        expected: 'feishu_message_http_500',
      },
      {
        name: 'message biz error',
        handler: (url) =>
          url.includes('tenant_access_token')
            ? new Response(JSON.stringify({ code: 0, tenant_access_token: 't-SECRET-TOKEN', expire: 7200 }))
            : new Response(JSON.stringify({ code: 230001, msg: 't-SECRET-TOKEN' })),
        expected: 'feishu_message_error_230001',
      },
      {
        name: 'network failure',
        handler: () => {
          throw new Error('request failed with app-SECRET-value and Bearer t-SECRET-TOKEN');
        },
        expected: 'feishu_network_error',
      },
    ];
    for (const tc of cases) {
      const { fetchImpl } = makeFetchRecorder(tc.handler);
      const notifier = new FeishuAppNotifier({
        appId: 'cli',
        appSecret: 'app-SECRET-value',
        receiveId: 'oc_chat',
        receiveIdType: 'chat_id',
        pwaBaseUrl: 'https://example.com',
        fetchImpl,
      });
      const result = await notifier.send(helpSummary());
      expect(result, tc.name).toEqual({ channel: 'feishu-app', ok: false, error: tc.expected });
      expect(JSON.stringify(result)).not.toContain('app-SECRET-value');
      expect(JSON.stringify(result)).not.toContain('t-SECRET-TOKEN');
    }
  });
});

describe('buildFeishuCardPayload interactive button gating', () => {
  it('emits interactive buttons only for complete help_request provenance from sanitized summary', () => {
    const payload = buildFeishuCardPayload(helpSummary(), 'https://example.com', { enableInteractiveButtons: true });
    expect(actionsOf(payload).map((a) => a.value).slice(0, 2)).toEqual([
      { target_id: 'help:17', host_id: 'host-1', project_id: 'proj:1', decision: 'approve', expected_revision: 17 },
      { target_id: 'help:17', host_id: 'host-1', project_id: 'proj:1', decision: 'reject', expected_revision: 17 },
    ]);
    expect(actionsOf(payload)[2]!.value).toBeUndefined();
    expect(actionsOf(payload).slice(0, 2).map((a) => a.text)).toEqual([
      { tag: 'plain_text', content: '批准' },
      { tag: 'plain_text', content: '打回' },
    ]);

    const injected = buildFeishuCardPayload(helpSummary(), 'https://example.com', {
      enableInteractiveButtons: true,
      host_id: 'evil-host',
      project_id: 'evil-project',
      expected_revision: 999,
    } as never);
    expect(actionsOf(injected)).toHaveLength(3);
    expect(actionsOf(injected)[0]!.value).toMatchObject({ host_id: 'host-1', project_id: 'proj:1', expected_revision: 17 });
  });

  it('degrades to link-only when any gate fails and never leaks rejected secrets', () => {
    const linkOnly = [
      helpSummary({ action_kind: 'turn_approval' }),
      helpSummary({ action_kind: 'view_only' }),
      helpSummary({ host_id: undefined }),
      helpSummary({ host_id: 'a'.repeat(65) }),
      helpSummary({ scope_project_id: undefined }),
      helpSummary({ scope_project_id: 'sk-1234567890abcdef' }),
      helpSummary({ expected_revision: undefined }),
      helpSummary({ expected_revision: 0 }),
      helpSummary({ expected_revision: 1.5 }),
      helpSummary({ expected_revision: Number.MAX_SAFE_INTEGER + 1 }),
      helpSummary({ target_id: '' }),
      helpSummary({ target_id: 'a'.repeat(129) }),
      helpSummary({ target_id: 'sk-1234567890abcdef' }),
    ];
    for (const summary of linkOnly) {
      const payload = buildFeishuCardPayload(summary, 'https://example.com', { enableInteractiveButtons: true });
      expect(actionsOf(payload), JSON.stringify(summary)).toHaveLength(1);
      expect(JSON.stringify(payload)).not.toContain('sk-1234567890abcdef');
    }
    const viewOnly = buildFeishuCardPayload(helpSummary({ action_kind: 'view_only' }), 'https://example.com');
    expect(actionsOf(viewOnly)[0]!.text).toEqual({ tag: 'plain_text', content: '查看详情' });
  });
});

function varint(value: number | bigint): number[] {
  let v = BigInt(value);
  const out: number[] = [];
  while (v >= 0x80n) {
    out.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  out.push(Number(v));
  return out;
}

function lenDelimited(tag: number, content: number[]): number[] {
  return [(tag << 3) | 2, ...varint(content.length), ...content];
}

function headerBytes(key: string, value: string): number[] {
  const k = Array.from(Buffer.from(key, 'utf-8'));
  const v = Array.from(Buffer.from(value, 'utf-8'));
  return lenDelimited(5, [...lenDelimited(1, k), ...lenDelimited(2, v)]);
}

function frameWithHeaders(headers: Array<[string, string]>): FeishuPbFrame {
  return {
    seqId: 42n,
    logId: 7n,
    service: 100,
    method: 1,
    headers: headers.map(([key, value]) => ({ key, value })),
    payload: Buffer.from('hello'),
  };
}

describe('feishuWsCodec', () => {
  it('round-trips all 9 protobuf pbbp2.Frame fields', () => {
    const frame: FeishuPbFrame = {
      seqId: 9007199254740993n,
      logId: 12345678901234567890n,
      service: 2147483647,
      method: 1,
      headers: [
        { key: 'type', value: 'data' },
        { key: 'message_id', value: 'msg-1' },
      ],
      payloadEncoding: 'json',
      payloadType: 'application/json',
      payload: new Uint8Array([0, 1, 2, 255]),
      logIdNew: 'log-new',
    };
    const decoded = decodeFeishuFrame(encodeFeishuFrame(frame));
    expect(decoded).toEqual(frame);
    expect(getFeishuHeader(decoded, 'message_id')).toBe('msg-1');
    expect(getFeishuHeader(decoded, 'missing')).toBeUndefined();
  });

  it('decodes an independently hand-crafted raw protobuf frame fixture', () => {
    const raw = new Uint8Array([
      ...varint((1 << 3) | 0), ...varint(300),
      ...varint((2 << 3) | 0), ...varint(1),
      ...varint((3 << 3) | 0), ...varint(12345),
      ...varint((4 << 3) | 0), ...varint(0),
      ...headerBytes('type', 'ping'),
      ...lenDelimited(6, Array.from(Buffer.from('json'))),
      ...lenDelimited(8, [0x7b, 0x7d]),
      ...lenDelimited(9, Array.from(Buffer.from('log-new-1'))),
    ]);
    expect(decodeFeishuFrame(raw)).toEqual({
      seqId: 300n,
      logId: 1n,
      service: 12345,
      method: 0,
      headers: [{ key: 'type', value: 'ping' }],
      payloadEncoding: 'json',
      payload: new Uint8Array([0x7b, 0x7d]),
      logIdNew: 'log-new-1',
    });
  });

  it('rejects truncated, malformed, and out-of-spec protobuf frames', () => {
    const bad: number[][] = [
      [0x08, 0x80],
      [0x2a, 0x05, 0x61],
      [0x0d],
      [0x78, 0x01],
      [0x20, 0x05],
      [0x2a, 0x02, 0x08, 0x01],
      [0x08, ...Array(10).fill(0x81), 0x01],
    ];
    for (const bytes of bad) {
      expect(() => decodeFeishuFrame(new Uint8Array(bytes))).toThrow();
    }
  });

  it('extracts service_id strictly and parses endpoint config with defaults', () => {
    expect(extractFeishuServiceId('wss://example.com/ws?service_id=12345&foo=bar')).toBe(12345);
    expect(extractFeishuServiceId('wss://example.com/ws?service_id=0')).toBe(0);
    expect(extractFeishuServiceId('wss://example.com/ws?service_id=2147483647')).toBe(2147483647);
    for (const url of [
      'wss://example.com/ws',
      'wss://example.com/ws?service_id=',
      'wss://example.com/ws?service_id=-1',
      'wss://example.com/ws?service_id=12.3',
      'wss://example.com/ws?service_id=2147483648',
      'not a url',
    ]) {
      expect(() => extractFeishuServiceId(url), url).toThrow('missing_feishu_service_id');
    }

    const info = parseFeishuWsEndpointResponse({
      code: 0,
      data: {
        URL: 'wss://example.com/ws?service_id=777',
        ClientConfig: { PingInterval: 30, ReconnectInterval: 5, ReconnectCount: 3, ReconnectNonce: 15 },
      },
    });
    expect(info).toEqual({
      url: 'wss://example.com/ws?service_id=777',
      serviceId: 777,
      clientConfig: { pingIntervalSec: 30, reconnectIntervalSec: 5, reconnectCount: 3, reconnectNonceSec: 15 },
    });
    expect(
      parseFeishuWsEndpointResponse({ code: 0, data: { URL: 'wss://example.com/ws?service_id=1' } }).clientConfig,
    ).toEqual({ pingIntervalSec: 120, reconnectIntervalSec: 120, reconnectCount: -1, reconnectNonceSec: 30 });
    expect(() => parseFeishuWsEndpointResponse({ code: 1, data: {} })).toThrow();
    expect(() => parseFeishuWsEndpointResponse({ code: 0, data: { URL: 'wss://example.com/ws' } })).toThrow('missing_feishu_service_id');
  });

  it('builds ping/pong and correlated base64 data response frames', () => {
    const ping = decodeFeishuFrame(buildFeishuPingFrame(4321, 99n));
    expect(ping).toMatchObject({ seqId: 99n, logId: 0n, service: 4321, method: 0, headers: [{ key: 'type', value: 'ping' }] });

    const pong = decodeFeishuFrame(buildFeishuPongFrame({ ...ping, logId: 55n, headers: [...ping.headers, { key: 'trace', value: 'x' }] }));
    expect(pong).toMatchObject({
      seqId: 99n,
      logId: 55n,
      service: 4321,
      method: 0,
      headers: [{ key: 'trace', value: 'x' }, { key: 'type', value: 'pong' }],
    });

    const response = {
      code: 200,
      headers: { 'X-Request-Id': 'rid-1' },
      data: { toast: { type: 'success', content: '批准成功' } },
    };
    const req = frameWithHeaders([['type', 'data'], ['biz_rt', '1']]);
    const resFrame = decodeFeishuFrame(buildFeishuDataResponseFrame(req, response, 12.6));
    expect(resFrame).toMatchObject({ seqId: 42n, logId: 7n, service: 100, method: 1 });
    expect(getFeishuHeader(resFrame, 'biz_rt')).toBe('13');
    expect(getFeishuHeader(resFrame, 'type')).toBe('data');
    expect(getFeishuHeader(resFrame, 'X-Request-Id')).toBeUndefined();
    const body = JSON.parse(Buffer.from(resFrame.payload ?? new Uint8Array()).toString('utf-8')) as {
      code: number;
      headers: Record<string, string>;
      data: string;
    };
    expect(body.code).toBe(200);
    expect(body.headers).toEqual({ 'X-Request-Id': 'rid-1' });
    expect(JSON.parse(Buffer.from(body.data, 'base64').toString('utf-8'))).toEqual(response.data);

    const noData = decodeFeishuFrame(buildFeishuDataResponseFrame(req, { code: 400 }, -5));
    expect(getFeishuHeader(noData, 'biz_rt')).toBe('0');
    expect(JSON.parse(Buffer.from(noData.payload ?? new Uint8Array()).toString('utf-8'))).toEqual({
      code: 400,
      headers: {},
      data: '',
    });
  });
});

function chunkFrame(headers: Array<[string, string]>, payload: string): FeishuPbFrame {
  return {
    ...frameWithHeaders([]),
    headers: headers.map(([key, value]) => ({ key, value })),
    payload: Buffer.from(payload),
  };
}

describe('FeishuChunkAssembler', () => {
  it('assembles multi-part frames in seq order and preserves firstFrame/firstReceivedAtMs', () => {
    const asm = new FeishuChunkAssembler();
    const part1 = chunkFrame([['message_id', 'm1'], ['sum', '2'], ['seq', '1']], 'WORLD');
    const p1 = asm.push(part1, 1000);
    expect(p1).toMatchObject({ status: 'pending', messageId: 'm1', firstReceivedAtMs: 1000, firstFrame: part1 });
    expect(asm.pendingCount).toBe(1);

    const part0 = chunkFrame([['message_id', 'm1'], ['sum', '2'], ['seq', '0']], 'HELLO ');
    const done = asm.push(part0, 1100);
    expect(done.status).toBe('complete');
    expect(done.firstReceivedAtMs).toBe(1000);
    expect(Buffer.from(done.payload).toString('utf-8')).toBe('HELLO WORLD');
    expect(asm.pendingCount).toBe(0);

    const single = asm.push(chunkFrame([['message_id', 'm2']], 'SOLO'), 1200);
    expect(single.status).toBe('complete');
    expect(Buffer.from(single.payload).toString('utf-8')).toBe('SOLO');
    expect(single.firstReceivedAtMs).toBe(1200);
  });

  it('returns expired with provenance and prunes stale assemblies', () => {
    const asm = new FeishuChunkAssembler({ maxAssemblyMs: 1000 });
    const first = chunkFrame([['message_id', 'm1'], ['sum', '3'], ['seq', '0']], 'a');
    expect(asm.push(first, 1000).status).toBe('pending');
    const expired = asm.push(chunkFrame([['message_id', 'm1'], ['sum', '3'], ['seq', '1']], 'b'), 2001);
    expect(expired).toEqual({ status: 'expired', messageId: 'm1', firstReceivedAtMs: 1000, firstFrame: first });
    expect(asm.pendingCount).toBe(0);

    asm.push(chunkFrame([['message_id', 'm2'], ['sum', '2'], ['seq', '0']], 'x'), 1000);
    asm.push(chunkFrame([['message_id', 'm3'], ['sum', '2'], ['seq', '0']], 'y'), 1500);
    expect(asm.push(chunkFrame([['message_id', 'm4'], ['sum', '2'], ['seq', '0']], 'z'), 2101).status).toBe('pending');
    expect(asm.pendingCount).toBe(2);
    expect(asm.drop('m3')).toBe(true);
    expect(asm.drop('m3')).toBe(false);
    expect(asm.pendingCount).toBe(1);
  });

  it('enforces maxAssembledBytes and maxAssemblies', () => {
    const asm = new FeishuChunkAssembler({ maxAssembledBytes: 10, maxAssemblies: 1 });
    asm.push(chunkFrame([['message_id', 'm1'], ['sum', '2'], ['seq', '0']], '123456'), 1000);
    expect(asm.push(chunkFrame([['message_id', 'm1'], ['sum', '2'], ['seq', '1']], '67890'), 1001)).toEqual({ status: 'oversized' });
    expect(asm.pendingCount).toBe(0);
    expect(asm.push(chunkFrame([['message_id', 'solo']], '12345678901'), 1002)).toEqual({ status: 'oversized' });

    asm.push(chunkFrame([['message_id', 'm2'], ['sum', '2'], ['seq', '0']], 'a'), 1003);
    expect(asm.push(chunkFrame([['message_id', 'm3'], ['sum', '2'], ['seq', '0']], 'b'), 1004)).toEqual({ status: 'saturated' });
    expect(asm.push(chunkFrame([['message_id', 'm2'], ['sum', '2'], ['seq', '1']], 'c'), 1005).status).toBe('complete');
  });
});

function schema2Callback(nowSec: number, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  const value = {
    target_id: 'help:17',
    host_id: 'host-1',
    project_id: 'proj:1',
    decision: 'approve',
    expected_revision: 17,
    ...((overrides.value as Record<string, unknown> | undefined) ?? {}),
  };
  const { value: _ignored, ...rest } = overrides;
  return {
    schema: '2.0',
    header: {
      event_id: 'evt-123',
      event_type: 'card.action.trigger',
      token: 'verify-token',
      create_time: String(nowSec * 1000),
      ...rest,
    },
    event: {
      operator: { open_id: 'ou_owner' },
      action: { value },
    },
  };
}

describe('parseFeishuCardCallback', () => {
  const nowSec = 1_760_000_000;
  const opts = { verificationToken: 'verify-token', nowSec, maxSkewSec: 300 };

  it('accepts official nested Schema 2.0 (ms and sec), flat, and operator.open_id callbacks', () => {
    expect(parseFeishuCardCallback(schema2Callback(nowSec), BINDINGS, opts)).toEqual({
      ok: true,
      eventId: 'evt-123',
      targetId: 'help:17',
      hostId: 'host-1',
      projectId: 'proj:1',
      decision: 'approve',
      expectedRevision: 17,
      actorDeviceId: 'dev-owner',
      actorRole: 'owner',
      openId: 'ou_owner',
      note: '',
    });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { create_time: String(nowSec) }), BINDINGS, opts).ok).toBe(true);
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { create_time: nowSec }), BINDINGS, opts).ok).toBe(true);

    const flat = {
      event_id: 'evt-flat',
      event_type: 'card.action.trigger',
      token: 'verify-token',
      create_time: String(nowSec * 1000),
      open_id: 'ou_operator',
      action: { value: { target_id: 'help:17', host_id: 'host-1', project_id: 'proj:1', decision: 'reject', expected_revision: 17 } },
    };
    expect(parseFeishuCardCallback(flat, BINDINGS, opts)).toMatchObject({
      ok: true,
      actorDeviceId: 'dev-operator',
      actorRole: 'operator',
      decision: 'reject',
    });
  });

  it('fails closed on invalid/expired timestamp, token, event_id, and event_type before RBAC', () => {
    for (const badTime of [undefined, 'abc', '-1', '17.5', {}, Number.NaN, 1.5]) {
      expect(parseFeishuCardCallback(schema2Callback(nowSec, { create_time: badTime }), BINDINGS, opts), String(badTime))
        .toMatchObject({ ok: false, error: 'invalid_feishu_timestamp' });
    }
    expect(parseFeishuCardCallback(schema2Callback(nowSec - 400), BINDINGS, opts)).toMatchObject({ ok: false, error: 'feishu_event_expired' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec + 400), BINDINGS, opts)).toMatchObject({ ok: false, error: 'feishu_event_expired' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { token: 'wrong-token' }), BINDINGS, opts)).toMatchObject({ ok: false, error: 'invalid_feishu_token' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { event_id: 'bad id!' }), BINDINGS, opts)).toMatchObject({ ok: false, error: 'invalid_feishu_event_id' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { event_type: 'im.message.receive_v1' }), BINDINGS, opts))
      .toMatchObject({ ok: false, error: 'unsupported_feishu_event_type' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { create_time: '0' }), BINDINGS, { ...opts, requireTimestamp: false }).ok).toBe(true);
  });

  it('fails closed on host/project mismatch, secrets, unauthorized open_id, and viewer role', () => {
    const projectOpts = { ...opts, expectedHostId: 'host-1', expectedProjectId: 'proj:1' };
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { value: { host_id: '' } }), BINDINGS, projectOpts))
      .toMatchObject({ ok: false, error: 'invalid_feishu_host_id' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { value: { host_id: 'host-2' } }), BINDINGS, projectOpts))
      .toMatchObject({ ok: false, error: 'feishu_host_mismatch' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { value: { project_id: undefined } }), BINDINGS, projectOpts))
      .toMatchObject({ ok: false, error: 'invalid_feishu_project_id' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { value: { project_id: 'sk-1234567890abcdef' } }), BINDINGS, projectOpts))
      .toMatchObject({ ok: false, error: 'invalid_feishu_project_id' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { value: { project_id: 'proj:2' } }), BINDINGS, projectOpts))
      .toMatchObject({ ok: false, error: 'feishu_project_mismatch' });

    const stranger = schema2Callback(nowSec);
    (stranger.event as { operator: { open_id: string } }).operator.open_id = 'ou_stranger';
    expect(parseFeishuCardCallback(stranger, BINDINGS, opts)).toMatchObject({ ok: false, error: 'feishu_open_id_unauthorized' });
    const viewer = schema2Callback(nowSec);
    (viewer.event as { operator: { open_id: string } }).operator.open_id = 'ou_viewer';
    expect(parseFeishuCardCallback(viewer, BINDINGS, opts)).toMatchObject({ ok: false, error: 'insufficient_device_role' });
    expect(parseFeishuCardCallback(schema2Callback(nowSec, { value: { target_id: 'sk-1234567890abcdef' } }), BINDINGS, opts))
      .toMatchObject({ ok: false, error: 'invalid_feishu_action_payload' });
  });
});

function outcome(code: string, content: string, ok = false): FeishuActionOutcome {
  return { ok, status: 409, code, toast: { type: 'error', content } };
}

function acquireAndCommit(
  deduper: BoundedEventDeduper,
  eventId: string,
  result: FeishuActionOutcome,
  nowMs: number,
): boolean {
  const begun = deduper.begin(eventId, nowMs);
  if (begun.status !== 'acquired') throw new Error(`expected acquired for ${eventId}: ${begun.status}`);
  return deduper.commit(eventId, result, begun.attemptId, nowMs);
}

describe('BoundedEventDeduper', () => {
  it('tracks in-flight, saturated, committed replay, and sanitizes toast content', () => {
    const deduper = new BoundedEventDeduper({ maxInFlight: 1, maxEntries: 2 });
    const b1 = deduper.begin('e1', 1000);
    expect(b1.status).toBe('acquired');
    expect(deduper.begin('e1', 1001)).toEqual({ status: 'in_flight' });
    expect(deduper.begin('e2', 1001)).toEqual({ status: 'saturated' });
    expect(deduper.commit('e1', outcome('conflict', 'a'.repeat(250) + '\nline2'), b1.status === 'acquired' ? b1.attemptId : -1, 1002)).toBe(true);
    expect(deduper.inFlightCount).toBe(0);
    expect(deduper.committedCount).toBe(1);
    const replay = deduper.begin('e1', 1003);
    expect(replay.status).toBe('committed');
    if (replay.status === 'committed') {
      expect(replay.outcome.toast.content.length).toBeLessThanOrEqual(200);
      expect(replay.outcome.toast.content).not.toContain('\n');
      expect(replay.outcome.code).toBe('conflict');
    }
  });

  it('isolates stale attemptIds from clearing or overwriting newer retries', () => {
    const deduper = new BoundedEventDeduper();
    const first = deduper.begin('e1', 1000);
    expect(first.status).toBe('acquired');
    const oldAttempt = first.status === 'acquired' ? first.attemptId : -1;
    expect(deduper.abort('e1', oldAttempt + 999, 1001)).toBe(false);
    expect(deduper.commit('e1', outcome('stale', 'stale'), oldAttempt + 999, 1001)).toBe(false);
    expect(deduper.committedCount).toBe(0);
    expect(deduper.abort('e1', oldAttempt, 1001)).toBe(true);
    expect(deduper.begin('e1', 1002)).toEqual({ status: 'acquired', attemptId: oldAttempt + 1 });

    expect(deduper.commit('e1', outcome('stale', 'stale'), oldAttempt, 1003)).toBe(false);
    expect(deduper.committedCount).toBe(0);
    expect(deduper.inFlightCount).toBe(1);
    expect(deduper.commit('e1', outcome('final', 'final'), oldAttempt + 1, 1004)).toBe(true);
    expect(deduper.begin('e1', 1005)).toMatchObject({ status: 'committed', outcome: { code: 'final' } });
  });

  it('requires an owned, non-expired attemptId on abort and commit', () => {
    const deduper = new BoundedEventDeduper({ inFlightTtlMs: 100 });
    const begun = deduper.begin('e-active', 1000);
    expect(begun.status).toBe('acquired');
    if (begun.status !== 'acquired') return;
    const attemptId = begun.attemptId;

    expect(deduper.abort('e-active', undefined as unknown as number, 1001)).toBe(false);
    expect(deduper.commit('e-active', outcome('bad', 'bad'), undefined as unknown as number, 1001)).toBe(false);
    expect(deduper.abort('e-active', attemptId + 999, 1001)).toBe(false);
    expect(deduper.commit('e-active', outcome('bad', 'bad'), attemptId + 999, 1001)).toBe(false);
    expect(deduper.abort('e-missing', attemptId, 1001)).toBe(false);
    expect(deduper.commit('e-missing', outcome('bad', 'bad'), attemptId, 1001)).toBe(false);
    expect(deduper.inFlightCount).toBe(1);
    expect(deduper.committedCount).toBe(0);
    expect(deduper.begin('e-active', 1002)).toEqual({ status: 'in_flight' });

    // Expired in-flight attempt cannot be committed or aborted by its old attemptId.
    expect(deduper.commit('e-active', outcome('stale', 'stale'), attemptId, 1101)).toBe(false);
    expect(deduper.abort('e-active', attemptId, 1101)).toBe(false);
    expect(deduper.committedCount).toBe(0);
    expect(acquireAndCommit(deduper, 'e-active', outcome('final', 'final'), 1102)).toBe(true);
    expect(deduper.begin('e-active', 1103)).toMatchObject({ status: 'committed', outcome: { code: 'final' } });
  });

  it('abort uses live clock and prunes/rejects expired attempts without mutating committed state', async () => {
    const realClock = new BoundedEventDeduper({ inFlightTtlMs: 10 });
    const begun = realClock.begin('e-expired');
    expect(begun.status).toBe('acquired');
    if (begun.status !== 'acquired') return;
    await new Promise((r) => setTimeout(r, 45));
    expect(realClock.abort('e-expired', begun.attemptId)).toBe(false);
    expect(realClock.committedCount).toBe(0);
    expect(realClock.inFlightCount).toBe(0);
    expect(realClock.begin('e-expired')).toMatchObject({ status: 'acquired' });

    const logical = new BoundedEventDeduper({ inFlightTtlMs: 25 });
    const logicalBegun = logical.begin('e', 1000);
    expect(logicalBegun.status).toBe('acquired');
    if (logicalBegun.status !== 'acquired') return;
    expect(logical.abort('e', logicalBegun.attemptId, 1050)).toBe(false);
    expect(logical.committedCount).toBe(0);
  });

  it('prunes expired committed/in-flight entries and evicts oldest committed when full', () => {
    const deduper = new BoundedEventDeduper({ maxEntries: 2, ttlMs: 1000, inFlightTtlMs: 500 });
    expect(acquireAndCommit(deduper, 'e1', outcome('c1', 'one'), 1000)).toBe(true);
    expect(acquireAndCommit(deduper, 'e2', outcome('c2', 'two'), 1100)).toBe(true);
    expect(acquireAndCommit(deduper, 'e3', outcome('c3', 'three'), 1200)).toBe(true);
    expect(deduper.committedCount).toBe(2);
    expect(deduper.begin('e1', 1200).status).toBe('acquired');
    expect(deduper.begin('e2', 2100).status).toBe('committed');
    expect(deduper.committedCount).toBe(2);
    expect(deduper.begin('e3', 2201).status).toBe('acquired');
    expect(deduper.committedCount).toBe(0);
    expect(deduper.begin('inflight-stale', 2300).status).toBe('acquired');
    expect(deduper.begin('another', 2801).status).toBe('acquired');
    expect(deduper.inFlightCount).toBe(1);
  });
});

describe('toast and bindings helpers', () => {
  it('sanitizes toast content and parses strict bindings JSON', () => {
    expect(buildFeishuCardActionToast('success', '  ok\r\nline\t内容  ')).toEqual({
      toast: { type: 'success', content: 'ok line 内容' },
    });
    expect(buildFeishuCardActionToast('error', 'x'.repeat(500)).toast.content.length).toBe(200);

    const bindings = parseFeishuBindingsJson(
      JSON.stringify([
        { openId: 'ou_1', deviceId: 'dev-1', role: 'owner' },
        { openId: 'ou_2', deviceId: 'dev-2', role: 'operator' },
        { openId: 'ou_3', deviceId: 'dev-3', role: 'viewer' },
      ]),
    );
    expect(bindings).toHaveLength(3);
    for (const raw of [
      '{}',
      '[{"openId":"","deviceId":"d","role":"owner"}]',
      '[{"openId":"o","deviceId":"","role":"owner"}]',
      '[{"openId":"o","deviceId":"d","role":"admin"}]',
      '{bad json',
    ]) {
      expect(() => parseFeishuBindingsJson(raw), raw).toThrow('invalid_feishu_bindings');
    }
  });
});

const RFC_UA_PUB = 'BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4';
const RFC_UA_PRIV = 'q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94';
const RFC_AS_PUB = 'BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8';
const RFC_AS_PRIV = 'yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw';
const RFC_AUTH = 'BTBZMqHH6r4Tts7J_aSIgg';
const RFC_SALT = 'DGv6ra1nlYgDCS1FRnbzlw';
const RFC_PLAINTEXT = 'When I grow up, I want to be a watermelon';
const RFC_EXPECTED_BODY = 'DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN';
const RFC_EXPECTED_IKM = 'S4lYMb_L0FxCeq0WhDx813KgSYqU26kOyzWUdsXYyrg';
const RFC_EXPECTED_CEK = 'oIhVW04MRdy2XN9CiKLxTg';
const RFC_EXPECTED_NONCE = '4h_95klXJ5E_qnoN';

function privateKeyFromRawScalar(d: string): KeyObject {
  const scalar = Buffer.from(fromBase64Url(d));
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(scalar);
  const pub = ecdh.getPublicKey();
  return createPrivateKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      d,
      x: pub.subarray(1, 33).toString('base64url'),
      y: pub.subarray(33, 65).toString('base64url'),
    },
    format: 'jwk',
  });
}

function makeUaKeys(): { p256dh: string; auth: string; privateKey: KeyObject; rawPublic: Uint8Array } {
  const scalar = randomBytes(32);
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(scalar);
  const rawPublic = ecdh.getPublicKey();
  const privateKey = createPrivateKey({
    key: {
      kty: 'EC',
      crv: 'P-256',
      d: scalar.toString('base64url'),
      x: rawPublic.subarray(1, 33).toString('base64url'),
      y: rawPublic.subarray(33, 65).toString('base64url'),
    },
    format: 'jwk',
  });
  const auth = randomBytes(16);
  return { p256dh: toBase64Url(rawPublic), auth: toBase64Url(auth), privateKey, rawPublic };
}

function makeSubscription(endpoint: string, keys: ReturnType<typeof makeUaKeys>): WebPushActiveSubscription {
  return {
    subscriptionId: 'sub-1',
    deviceId: 'dev-1',
    clientPublicKey: 'client-key',
    keyEpoch: 3,
    endpoint,
    keys: { p256dh: keys.p256dh, auth: keys.auth },
  };
}

function parseVapidHeader(header: string): { jwt: string; key: string; signingInput: string; signature: Buffer; payload: Record<string, unknown> } {
  const match = /^vapid t=([A-Za-z0-9_.-]+), k=([A-Za-z0-9_-]+)$/.exec(header);
  if (!match) throw new Error('invalid_vapid_header');
  const parts = match[1]!.split('.');
  if (parts.length !== 3) throw new Error('invalid_jwt');
  const payload = JSON.parse(Buffer.from(fromBase64Url(parts[1]!)).toString('utf8')) as Record<string, unknown>;
  return {
    jwt: match[1]!,
    key: match[2]!,
    signingInput: `${parts[0]}.${parts[1]}`,
    signature: Buffer.from(fromBase64Url(parts[2]!)),
    payload,
  };
}

function makeAesKey(): string {
  for (;;) {
    const candidate = randomBytes(32).toString('base64').replace(/=+$/, '');
    if (!/[+/]/.test(candidate)) return candidate;
  }
}

function weComXml(fields: Record<string, string>): string {
  return `<xml>${Object.entries(fields).map(([k, v]) => `<${k}><![CDATA[${v}]]></${k}>`).join('')}</xml>`;
}

describe('WebPush VAPID (RFC 8291 / 8292 / 8030)', () => {
  it('matches RFC 8291 Appendix A normative IKM, CEK, NONCE, header, and ciphertext', () => {
    const ecdhSecret = Buffer.from(fromBase64Url('kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs'));
    const uaPubRaw = Buffer.from(fromBase64Url(RFC_UA_PUB));
    const asPubRaw = Buffer.from(fromBase64Url(RFC_AS_PUB));
    const authSecret = Buffer.from(fromBase64Url(RFC_AUTH));
    const salt = Buffer.from(fromBase64Url(RFC_SALT));
    const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0', 'utf8'), uaPubRaw, asPubRaw]);
    const ikm = Buffer.from(hkdfSync('sha256', ecdhSecret, authSecret, keyInfo, 32));
    const cek = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16));
    const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12));
    expect(toBase64Url(ikm)).toBe(RFC_EXPECTED_IKM);
    expect(toBase64Url(cek)).toBe(RFC_EXPECTED_CEK);
    expect(toBase64Url(nonce)).toBe(RFC_EXPECTED_NONCE);

    const encrypted = encryptWebPushPayload(Buffer.from(RFC_PLAINTEXT, 'utf8'), { p256dh: RFC_UA_PUB, auth: RFC_AUTH }, {
      salt,
      senderPrivateKey: privateKeyFromRawScalar(RFC_AS_PRIV),
      senderPublicKeyRaw: asPubRaw,
      recordSize: 4096,
    });
    expect(toBase64Url(encrypted)).toBe(RFC_EXPECTED_BODY);
    expect(encrypted.byteLength).toBe(144);
    const decrypted = decryptWebPushPayload(encrypted, privateKeyFromRawScalar(RFC_UA_PRIV), uaPubRaw, authSecret);
    expect(Buffer.from(decrypted).toString('utf8')).toBe(RFC_PLAINTEXT);
  });

  it('signs RFC 8292 ES256 VAPID JWT with an independent key from ECDH and enforces config', () => {
    const keys = generateVapidKeyPair();
    expect(() => validateVapidConfig(keys, 'mailto:ops@example.com')).not.toThrow();
    expect(fromBase64Url(keys.publicKey)[0]).toBe(0x04);
    const nowSec = 1700000000;
    const header = buildVapidAuthHeader({
      endpoint: 'https://push.example.net/push/abc',
      subject: 'mailto:ops@example.com',
      ...keys,
      jwtTtlSec: 43200,
      nowSec,
    });
    const parsed = parseVapidHeader(header);
    expect(parsed.key).toBe(keys.publicKey);
    expect(parsed.payload).toEqual({ aud: 'https://push.example.net', exp: nowSec + 43200, sub: 'mailto:ops@example.com' });
    const pubKey = createPublicKey({
      key: Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), Buffer.from(fromBase64Url(keys.publicKey))]),
      format: 'der',
      type: 'spki',
    });
    expect(verify('sha256', Buffer.from(parsed.signingInput), { key: pubKey, dsaEncoding: 'ieee-p1363' }, parsed.signature)).toBe(true);
    const capped = parseVapidHeader(buildVapidAuthHeader({ endpoint: 'https://push.example.net/p', subject: 'mailto:a@b.c', ...keys, jwtTtlSec: 999999, nowSec }));
    expect(capped.payload.exp).toBe(nowSec + 86400);
  });

  it('rejects invalid VAPID keys, mismatched keypairs, and non mailto/https subjects', () => {
    const keys = generateVapidKeyPair();
    const other = generateVapidKeyPair();
    expect(() => validateVapidConfig({ publicKey: other.publicKey, privateKey: keys.privateKey }, 'mailto:a@b.c')).toThrow('invalid_vapid_key_pair_mismatch');
    expect(() => validateVapidConfig({ publicKey: 'AQ', privateKey: keys.privateKey }, 'mailto:a@b.c')).toThrow('invalid_vapid_public_key');
    for (const subject of ['', 'http://example.com', 'mailto:a@b.c\n', 'ops@example.com', 'mailto:bad']) {
      expect(() => validateVapidConfig(keys, subject), subject).toThrow('invalid_vapid_subject');
    }
  });

  it('emits RFC 8030 §5.2 headers, distinct TTL, redirect=error, and lockscreen_minimal payload', async () => {
    const vapidKeys = generateVapidKeyPair();
    const uaKeys = makeUaKeys();
    const captured: Array<{ headers: Record<string, string>; body: Uint8Array; init: RequestInit }> = [];
    const fetchImpl = (async (_input: string | URL | Request, init?: RequestInit) => {
      captured.push({ headers: (init?.headers ?? {}) as Record<string, string>, body: new Uint8Array(init?.body as Uint8Array), init: init! });
      return new Response(null, { status: 201 });
    }) as typeof fetch;
    const notifier = new WebPushNotifier({
      vapidKeys,
      subject: 'mailto:ops@example.com',
      getSubscriptions: () => [makeSubscription('https://93.184.216.34/push/1', uaKeys)],
      fetchFn: fetchImpl,
      jwtTtlSec: 43200,
      deliveryTtlSec: 300,
    });
    const res = await notifier.send({
      severity: 'action_required',
      project_id: 'synodx',
      title: 'SECRET RAW PROMPT sk-abcdefghijklmnop',
      summary: 'SECRET RAW SUMMARY C:\\secret\\key.pem',
      action_kind: 'help_request',
      target_id: 'help:101',
      deep_link_fragment: '#/approvals/help:101',
    });
    expect(res).toEqual({ channel: 'webpush', ok: true });
    expect(captured).toHaveLength(1);
    const sent = captured[0]!;
    expect(sent.headers['Authorization']).toMatch(/^vapid t=/);
    expect(sent.headers['Content-Encoding']).toBe('aes128gcm');
    expect(sent.headers['Content-Type']).toBe('application/octet-stream');
    expect(sent.headers['Content-Length']).toBe(String(sent.body.byteLength));
    expect(sent.headers['TTL']).toBe('300');
    expect(sent.headers['TTL']).not.toBe('43200');
    expect(sent.headers['Urgency']).toBe('high');
    expect(sent.init.redirect).toBe('error');
    expect(sent.init.signal).toBeInstanceOf(AbortSignal);
    const decrypted = Buffer.from(decryptWebPushPayload(sent.body, uaKeys.privateKey, uaKeys.rawPublic, fromBase64Url(uaKeys.auth))).toString('utf8');
    expect(JSON.parse(decrypted)).toMatchObject({ schema: 'synodx-webpush-msg/1', severity: 'action_required', action_kind: 'help_request', target_id: 'help:101' });
    expect(decrypted).not.toContain('SECRET RAW');
    expect(decrypted).not.toContain('sk-abcdefghijklmnop');
    expect(toBase64Url(sent.body.subarray(21, 86))).not.toBe(vapidKeys.publicKey);
  });

  it('passes lockscreen_minimal projected NotifySummary (preserving validated scope_project_id) to getSubscriptions before delivery', async () => {
    const vapidKeys = generateVapidKeyPair();
    const alphaKeys = makeUaKeys();
    const betaKeys = makeUaKeys();
    const alphaSub = { ...makeSubscription('https://93.184.216.34/push/alpha', alphaKeys), subscriptionId: 'sub-alpha', deviceId: 'dev-alpha' };
    const betaSub = { ...makeSubscription('https://93.184.216.34/push/beta', betaKeys), subscriptionId: 'sub-beta', deviceId: 'dev-beta' };
    const observedSummaries: Array<NotifySummary | undefined> = [];
    const deliveredUrls: string[] = [];
    const fetchImpl = (async (input: string | URL | Request) => {
      deliveredUrls.push(String(input));
      return new Response(null, { status: 201 });
    }) as typeof fetch;

    const notifier = new WebPushNotifier({
      vapidKeys,
      subject: 'mailto:ops@example.com',
      getSubscriptions: (summary) => {
        observedSummaries.push(summary);
        if (summary?.scope_project_id === 'proj-alpha') return [alphaSub];
        return [];
      },
      fetchFn: fetchImpl,
    });

    const scopedRes = await notifier.send({
      severity: 'action_required',
      project_id: 'display-name',
      scope_project_id: 'proj-alpha',
      title: 'RAW SECRET TITLE sk-abcdefghijklmnop',
      summary: 'RAW SECRET SUMMARY C:\\secret\\key.pem',
      action_kind: 'help_request',
      target_id: 'help:101',
      deep_link_fragment: '#/approvals/help:101',
    });
    expect(scopedRes).toEqual({ channel: 'webpush', ok: true });
    expect(deliveredUrls).toEqual(['https://93.184.216.34/push/alpha']);
    expect(observedSummaries).toHaveLength(1);
    expect(observedSummaries[0]).toMatchObject({
      project_id: 'proj-alpha',
      scope_project_id: 'proj-alpha',
      title: 'SynodX · proj-alpha',
      action_kind: 'help_request',
      target_id: 'help:101',
    });
    expect(JSON.stringify(observedSummaries[0])).not.toContain('RAW SECRET');
    expect(JSON.stringify(observedSummaries[0])).not.toContain('sk-abcdefghijklmnop');

    const unscopedRes = await notifier.send({
      severity: 'info',
      project_id: 'bad/path/../project',
      scope_project_id: '../invalid',
      title: 'RAW SECRET UNSCOPED',
      summary: 'RAW SECRET',
      action_kind: 'view_only',
      target_id: 'evt-1',
      deep_link_fragment: '#/feed',
    });
    expect(unscopedRes).toEqual({ channel: 'webpush', ok: true });
    expect(deliveredUrls).toEqual(['https://93.184.216.34/push/alpha']);
    expect(observedSummaries).toHaveLength(2);
    expect(observedSummaries[1]?.scope_project_id).toBeUndefined();
    expect(observedSummaries[1]?.project_id).toBe('project');

    // Zero-arg legacy callback remains fully compatible.
    const legacyNotifier = new WebPushNotifier({
      vapidKeys,
      subject: 'mailto:ops@example.com',
      getSubscriptions: () => [betaSub],
      fetchFn: fetchImpl,
    });
    await expect(legacyNotifier.send(helpSummary())).resolves.toEqual({ channel: 'webpush', ok: true });
    expect(deliveredUrls).toEqual(['https://93.184.216.34/push/alpha', 'https://93.184.216.34/push/beta']);
  });

  it('blocks insecure schemes, credentials, loopback, metadata, CGNAT, and tunnel IPv6 targets', async () => {
    const blocked = [
      'https://localhost/p', 'https://a.localhost/p', 'https://127.0.0.1/p',
      'https://[::1]/p', 'https://10.1.2.3/p', 'https://169.254.169.254/p',
      'https://100.64.0.1/p', 'https://[fc00::1]/p', 'https://[::ffff:127.0.0.1]/p',
      'https://[::ffff:7f00:1]/p', 'https://[2002::1]/p', 'https://[2001:0000::1]/p',
      'https://[64:ff9b::10.0.0.1]/p', 'https://[64:ff9b:1::10.0.0.1]/p',
      'https://[fec0::1]/p', 'https://[::127.0.0.1]/p', 'https://[::10.0.0.1]/p',
      'https://192.168.1.1/p', 'https://172.16.0.1/p', 'https://0.0.0.0/p', 'https://224.0.0.1/p',
    ];
    for (const endpoint of blocked) {
      await expect(resolveSafePushTarget(endpoint), endpoint).rejects.toThrow('webpush_endpoint_blocked_ip');
    }
    await expect(resolveSafePushTarget('http://push.example.net/p')).rejects.toThrow('webpush_endpoint_insecure');
    await expect(resolveSafePushTarget('https://u:p@push.example.net/p')).rejects.toThrow('webpush_endpoint_credentials_forbidden');
    const mixedLookup = async () => [{ address: '93.184.216.34', family: 4 }, { address: '10.0.0.1', family: 4 }];
    await expect(resolveSafePushTarget('https://push.example.net/p', { lookupFn: mixedLookup })).rejects.toThrow('webpush_endpoint_blocked_ip');
    const ok = await resolveSafePushTarget('https://93.184.216.34/push/1');
    expect(ok).toMatchObject({ pinnedIp: '93.184.216.34', family: 4 });
  });

  it('rejects redirects and supports explicit allowLoopbackEndpoint with strict loopback gating', async () => {
    const lookupFn = async () => [{ address: '127.0.0.1', family: 4 }];
    const loopback = await resolveSafePushTarget('http://push.example.net:8080/p', { allowLoopbackEndpoint: true, lookupFn });
    expect(loopback).toMatchObject({ pinnedIp: '127.0.0.1', family: 4 });
    await expect(resolveSafePushTarget('http://93.184.216.34/p', { allowLoopbackEndpoint: true })).rejects.toThrow('webpush_endpoint_not_loopback');
    await expect(resolveSafePushTarget('http://u:p@127.0.0.1/p', { allowLoopbackEndpoint: true })).rejects.toThrow('webpush_endpoint_credentials_forbidden');
    const vapidKeys = generateVapidKeyPair();
    const fetchImpl = (async () => new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } })) as typeof fetch;
    const notifier = new WebPushNotifier({
      vapidKeys,
      subject: 'mailto:ops@example.com',
      getSubscriptions: () => [makeSubscription('http://127.0.0.1:8080/p', makeUaKeys())],
      allowLoopbackEndpoint: true,
      lookupFn,
      fetchFn: fetchImpl,
    });
    await expect(notifier.send(helpSummary())).resolves.toEqual({ channel: 'webpush', ok: false, error: 'webpush_redirect_forbidden' });
  });

  it('delivers via real pinned loopback HTTP transport with custom lookup and no redirect following', async () => {
    const uaKeys = makeUaKeys();
    const received: Array<{ headers: http.IncomingHttpHeaders; body: Buffer }> = [];
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, body: Buffer.concat(chunks) });
        if (req.url === '/redirect') {
          res.writeHead(302, { Location: 'http://127.0.0.1/other' });
          res.end();
        } else {
          res.writeHead(201);
          res.end();
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as { port: number }).port;
      const vapidKeys = generateVapidKeyPair();
      const notifier = new WebPushNotifier({
        vapidKeys,
        subject: 'mailto:ops@example.com',
        getSubscriptions: () => [makeSubscription(`http://push.example.net:${port}/ok`, uaKeys)],
        allowLoopbackEndpoint: true,
        lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      });
      const res = await notifier.send(helpSummary());
      expect(res).toEqual({ channel: 'webpush', ok: true });
      expect(received).toHaveLength(1);
      expect(received[0]!.headers['content-encoding']).toBe('aes128gcm');
      expect(received[0]!.headers['ttl']).toBe('300');
      expect(Buffer.from(decryptWebPushPayload(received[0]!.body, uaKeys.privateKey, uaKeys.rawPublic, fromBase64Url(uaKeys.auth))).toString('utf8')).toContain('synodx-webpush-msg/1');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('isolates a 410 recipient via Promise.allSettled while delivering to a healthy recipient', async () => {
    const vapidKeys = generateVapidKeyPair();
    const healthyKeys = makeUaKeys();
    const expiredKeys = makeUaKeys();
    const healthy = makeSubscription('https://93.184.216.34/ok', healthyKeys);
    const expired = makeSubscription('https://93.184.216.34/gone', expiredKeys);
    const expiredInfos: unknown[] = [];
    const bodies: Record<string, Uint8Array> = {};
    const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/gone')) return new Response(null, { status: 410 });
      bodies[url] = new Uint8Array(init?.body as Uint8Array);
      return new Response(null, { status: 201 });
    }) as typeof fetch;
    const notifier = new WebPushNotifier({
      vapidKeys,
      subject: 'mailto:ops@example.com',
      getSubscriptions: () => [expired, healthy],
      onSubscriptionExpired: (info) => { expiredInfos.push(info); throw new Error('callback failure'); },
      fetchFn: fetchImpl,
    });
    const res = await notifier.send({
      severity: 'action_required',
      project_id: 'synodx',
      title: 'RAW SECRET PROMPT',
      summary: 'RAW SECRET SUMMARY',
      action_kind: 'help_request',
      target_id: 'help:101',
      deep_link_fragment: '#/approvals/help:101',
    });
    expect(res).toEqual({ channel: 'webpush', ok: true });
    expect(expiredInfos).toEqual([{ endpoint: expired.endpoint, subscriptionId: 'sub-1', deviceId: 'dev-1', clientPublicKey: 'client-key', keyEpoch: 3 }]);
    const plaintext = Buffer.from(decryptWebPushPayload(bodies['https://93.184.216.34/ok']!, healthyKeys.privateKey, healthyKeys.rawPublic, fromBase64Url(healthyKeys.auth))).toString('utf8');
    expect(plaintext).toContain('synodx-webpush-msg/1');
    expect(plaintext).not.toContain('RAW SECRET');
  });

  it('fails closed on fetchFn with a DNS hostname while literal IP + fetchFn and DNS + pinned transport succeed', async () => {
    const vapidKeys = generateVapidKeyPair();
    const uaKeys = makeUaKeys();
    let fetchCalls = 0;
    const fetchImpl = (async () => { fetchCalls += 1; return new Response(null, { status: 201 }); }) as typeof fetch;
    const lookupFn = async () => [{ address: '127.0.0.1', family: 4 }];
    const fetchNotifier = new WebPushNotifier({
      vapidKeys,
      subject: 'mailto:ops@example.com',
      getSubscriptions: () => [makeSubscription('http://push.example.net:8080/p', uaKeys)],
      allowLoopbackEndpoint: true,
      lookupFn,
      fetchFn: fetchImpl,
    });
    await expect(fetchNotifier.send(helpSummary())).resolves.toEqual({
      channel: 'webpush',
      ok: false,
      error: 'webpush_unpinned_fetch_forbidden',
    });
    expect(fetchCalls).toBe(0);

    const literalNotifier = new WebPushNotifier({
      vapidKeys,
      subject: 'mailto:ops@example.com',
      getSubscriptions: () => [makeSubscription('https://93.184.216.34/push/1', uaKeys)],
      fetchFn: fetchImpl,
    });
    await expect(literalNotifier.send(helpSummary())).resolves.toEqual({ channel: 'webpush', ok: true });
    expect(fetchCalls).toBe(1);

    const server = http.createServer((_req, res) => { res.writeHead(201); res.end(); });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as { port: number }).port;
      const pinnedNotifier = new WebPushNotifier({
        vapidKeys,
        subject: 'mailto:ops@example.com',
        getSubscriptions: () => [makeSubscription(`http://push.example.net:${port}/p`, uaKeys)],
        allowLoopbackEndpoint: true,
        lookupFn,
      });
      await expect(pinnedNotifier.send(helpSummary())).resolves.toEqual({ channel: 'webpush', ok: true });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('validates deliveryTtlSec independently of jwtTtlSec, preserving 0 and values above 86400', async () => {
    const vapidKeys = generateVapidKeyPair();
    for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => new WebPushNotifier({
        vapidKeys,
        subject: 'mailto:ops@example.com',
        getSubscriptions: () => [],
        deliveryTtlSec: bad,
      }), String(bad)).toThrow('invalid_webpush_delivery_ttl');
    }
    const captured: string[] = [];
    const fetchImpl = (async (_input: string | URL | Request, init?: RequestInit) => {
      captured.push((init?.headers as Record<string, string>)['TTL']!);
      return new Response(null, { status: 201 });
    }) as typeof fetch;
    for (const [ttl, expected] of [[0, '0'], [undefined, '300'], [172800, '172800']] as const) {
      const notifier = new WebPushNotifier({
        vapidKeys,
        subject: 'mailto:ops@example.com',
        getSubscriptions: () => [makeSubscription('https://93.184.216.34/push/1', makeUaKeys())],
        fetchFn: fetchImpl,
        deliveryTtlSec: ttl,
        jwtTtlSec: 43200,
      });
      await expect(notifier.send(helpSummary())).resolves.toEqual({ channel: 'webpush', ok: true });
      expect(captured[captured.length - 1]).toBe(expected);
    }
  });

  it('settles at the per-recipient deadline when another recipient has a hung lookupFn', async () => {
    const server = http.createServer((_req, res) => { res.writeHead(201); res.end(); });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as { port: number }).port;
      const notifier = new WebPushNotifier({
        vapidKeys: generateVapidKeyPair(),
        subject: 'mailto:ops@example.com',
        getSubscriptions: () => [
          makeSubscription(`http://healthy.example.net:${port}/ok`, makeUaKeys()),
          makeSubscription(`http://hung.example.net:${port}/hang`, makeUaKeys()),
        ],
        allowLoopbackEndpoint: true,
        requestTimeoutMs: 40,
        lookupFn: (hostname) => hostname === 'hung.example.net'
          ? new Promise(() => undefined)
          : Promise.resolve([{ address: '127.0.0.1', family: 4 }]),
      });
      const started = Date.now();
      const res = await notifier.send(helpSummary());
      const elapsed = Date.now() - started;
      expect(res).toEqual({ channel: 'webpush', ok: true });
      expect(elapsed).toBeGreaterThanOrEqual(30);
      expect(elapsed).toBeLessThan(250);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('settles at the per-recipient deadline when another recipient has a held expiry callback', async () => {
    let expiredCalled = 0;
    const fetchImpl = (async (input: string | URL | Request) =>
      new Response(null, { status: String(input).includes('/gone') ? 410 : 201 })) as typeof fetch;
    const notifier = new WebPushNotifier({
      vapidKeys: generateVapidKeyPair(),
      subject: 'mailto:ops@example.com',
      getSubscriptions: () => [
        makeSubscription('https://93.184.216.34/ok', makeUaKeys()),
        makeSubscription('https://93.184.216.34/gone', makeUaKeys()),
      ],
      requestTimeoutMs: 40,
      fetchFn: fetchImpl,
      onSubscriptionExpired: () => { expiredCalled += 1; return new Promise(() => undefined); },
    });
    const started = Date.now();
    const res = await notifier.send(helpSummary());
    const elapsed = Date.now() - started;
    expect(res).toEqual({ channel: 'webpush', ok: true });
    expect(expiredCalled).toBe(1);
    expect(elapsed).toBeGreaterThanOrEqual(30);
    expect(elapsed).toBeLessThan(250);
  });

  it('settles at the per-recipient deadline when another recipient stalls the real loopback response', async () => {
    let resolveStalledClosed!: () => void;
    const stalledClosed = new Promise<void>((resolve) => { resolveStalledClosed = resolve; });
    const server = http.createServer((req, res) => {
      if (req.url === '/stall') {
        res.writeHead(201);
        res.flushHeaders();
        res.on('close', () => resolveStalledClosed());
        return;
      }
      res.writeHead(201);
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as { port: number }).port;
      const notifier = new WebPushNotifier({
        vapidKeys: generateVapidKeyPair(),
        subject: 'mailto:ops@example.com',
        getSubscriptions: () => [
          makeSubscription(`http://healthy.example.net:${port}/ok`, makeUaKeys()),
          makeSubscription(`http://stalled.example.net:${port}/stall`, makeUaKeys()),
        ],
        allowLoopbackEndpoint: true,
        requestTimeoutMs: 40,
        lookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      });
      const started = Date.now();
      const res = await notifier.send(helpSummary());
      const elapsed = Date.now() - started;
      expect(res).toEqual({ channel: 'webpush', ok: true });
      expect(elapsed).toBeGreaterThanOrEqual(30);
      expect(elapsed).toBeLessThan(250);
      await Promise.race([
        stalledClosed,
        new Promise((_resolve, reject) => setTimeout(() => reject(new Error('stalled_response_not_destroyed')), 300)),
      ]);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('WeCom callback crypto, RBAC, and notifier egress hardening', () => {
  it('round-trips WXBizMsgCrypt with published layout including pad=24 and pad=32', () => {
    const aesKey = makeAesKey();
    const key = Buffer.from(fromBase64Url(aesKey));
    const iv = key.subarray(0, 16);
    const corpId = 'ww1234567890';
    const random16 = Buffer.from('0123456789abcdef', 'utf8');
    for (const [len, expectedPad] of [[8, 24], [0, 32]] as const) {
      const plaintext = 'A'.repeat(len);
      const encrypted = encryptWeComMessage(aesKey, corpId, plaintext, random16);
      expect(decryptWeComMessage(aesKey, corpId, encrypted)).toBe(plaintext);
      const decipher = createDecipheriv('aes-256-cbc', key, iv);
      decipher.setAutoPadding(false);
      const decrypted = Buffer.concat([decipher.update(Buffer.from(encrypted, 'base64')), decipher.final()]);
      const pad = decrypted[decrypted.length - 1]!;
      expect(pad).toBe(expectedPad);
      for (let i = decrypted.length - pad; i < decrypted.length; i += 1) expect(decrypted[i]).toBe(pad);
      expect(decrypted.subarray(0, 16).equals(random16)).toBe(true);
      expect(decrypted.readUInt32BE(16)).toBe(len);
      expect(decrypted.subarray(20, 20 + len).toString('utf8')).toBe(plaintext);
      expect(decrypted.subarray(20 + len, decrypted.length - pad).toString('utf8')).toBe(corpId);
    }
  });

  it('rejects receiveId mismatch, invalid padding, invalid key, and SHA-1 signature mismatch', () => {
    const aesKey = makeAesKey();
    const encrypted = encryptWeComMessage(aesKey, 'ww_corp_ok', 'hello', Buffer.alloc(16, 7));
    expect(() => decryptWeComMessage(aesKey, 'ww_corp_bad', encrypted)).toThrow('wecom_receive_id_mismatch');
    const raw = Buffer.from(encrypted, 'base64');
    raw[raw.length - 1] = raw[raw.length - 1]! ^ 0xff;
    expect(() => decryptWeComMessage(aesKey, 'ww_corp_ok', raw.toString('base64'))).toThrow('invalid_wecom_padding');
    expect(() => decryptWeComMessage('short', 'ww_corp_ok', encrypted)).toThrow('invalid_wecom_encoding_aes_key');
    const sig = createHashSha1(['tok', '1700000000', 'n', encrypted]);
    expect(verifyWeComSignature('tok', '1700000000', 'n', encrypted, sig)).toBe(true);
    expect(verifyWeComSignature('tok', '1700000000', 'n', encrypted, '0'.repeat(40))).toBe(false);
    expect(verifyWeComSignature('tok', '1700000000', 'n', encrypted, 'nothex')).toBe(false);
  });

  it('verifies WeCom GET URL challenge and rejects tampered signature or oversized plaintext', () => {
    const aesKey = makeAesKey();
    const token = 'wecom-token';
    const echostr = encryptWeComMessage(aesKey, 'ww_corp', 'challenge-ok');
    const timestamp = '1700000000';
    const nonce = 'nonce-1';
    const signature = createHashSha1([token, timestamp, nonce, echostr]);
    expect(verifyWeComUrlChallenge({ token, encodingAesKey: aesKey, corpId: 'ww_corp', msgSignature: signature, timestamp, nonce, echostr })).toEqual({ ok: true, echostr: 'challenge-ok' });
    expect(verifyWeComUrlChallenge({ token, encodingAesKey: aesKey, corpId: 'ww_corp', msgSignature: 'f'.repeat(40), timestamp, nonce, echostr })).toEqual({ ok: false, error: 'invalid_wecom_signature' });
    const big = encryptWeComMessage(aesKey, 'ww_corp', 'x'.repeat(16385));
    const bigSig = createHashSha1([token, timestamp, nonce, big]);
    expect(verifyWeComUrlChallenge({ token, encodingAesKey: aesKey, corpId: 'ww_corp', msgSignature: bigSig, timestamp, nonce, echostr: big })).toEqual({ ok: false, error: 'wecom_echostr_too_large' });
  });

  it('extracts bounded XML fields and fails closed on DOCTYPE/ENTITY and oversize bodies', () => {
    expect(extractWeComXmlFields('<xml><MsgType><![CDATA[event]]></MsgType><Event>template_card_event</Event></xml>')).toEqual({ MsgType: 'event', Event: 'template_card_event' });
    for (const bad of [
      '<!DOCTYPE foo [<!ENTITY x "y">]><xml/>',
      '<xml><!ENTITY x "y"><Encrypt>boom</Encrypt></xml>',
      `<xml><Encrypt>${'x'.repeat(40000)}</Encrypt></xml>`,
    ]) {
      expect(() => extractWeComXmlFields(bad)).toThrow();
    }
  });

  it('accepts every valid PKCS#7 padding length 1..32 and rejects malformed padding', () => {
    const aesKey = makeAesKey();
    const corpId = 'ww_corp';
    const random16 = Buffer.from('0123456789abcdef', 'utf8');
    const key = Buffer.from(fromBase64Url(aesKey));
    const iv = key.subarray(0, 16);
    const encryptRaw = (decrypted: Buffer): string => {
      const cipher = createCipheriv('aes-256-cbc', key, iv);
      cipher.setAutoPadding(false);
      return Buffer.concat([cipher.update(decrypted), cipher.final()]).toString('base64');
    };
    for (let pad = 1; pad <= 32; pad += 1) {
      const msgLen = ((32 - pad - (20 + corpId.length)) % 32 + 32) % 32;
      const msg = 'm'.repeat(msgLen);
      const encrypted = encryptWeComMessage(aesKey, corpId, msg, random16);
      const decipher = createDecipheriv('aes-256-cbc', key, iv);
      decipher.setAutoPadding(false);
      const decrypted = Buffer.concat([decipher.update(Buffer.from(encrypted, 'base64')), decipher.final()]);
      expect(decrypted[decrypted.length - 1]).toBe(pad);
      expect(decryptWeComMessage(aesKey, corpId, encrypted)).toBe(msg);
    }
    const valid = encryptWeComMessage(aesKey, corpId, 'm'.repeat(12), random16);
    const decipher = createDecipheriv('aes-256-cbc', key, iv);
    decipher.setAutoPadding(false);
    const base = Buffer.concat([decipher.update(Buffer.from(valid, 'base64')), decipher.final()]);
    const pad = base[base.length - 1]!;
    expect(pad).toBeGreaterThan(1);
    for (const mutate of [
      (buf: Buffer) => { buf[buf.length - 1] = 0; },
      (buf: Buffer) => { buf[buf.length - 1] = 33; },
      (buf: Buffer) => { buf[buf.length - pad] = buf[buf.length - pad]! ^ 0xff; },
    ]) {
      const corrupted = Buffer.from(base);
      mutate(corrupted);
      expect(() => decryptWeComMessage(aesKey, corpId, encryptRaw(corrupted))).toThrow('invalid_wecom_padding');
    }
  });

  it('verifyAndDecryptWeComMessage collapses signature, padding, and receiveId errors uniformly', () => {
    const aesKey = makeAesKey();
    const token = 'wecom-token';
    const corpId = 'ww_corp';
    const timestamp = '1700000000';
    const nonce = 'nonce-1';
    const encrypted = encryptWeComMessage(aesKey, corpId, 'callback-ok', Buffer.alloc(16, 3));
    const msgSignature = createHashSha1([token, timestamp, nonce, encrypted]);
    const args = { token, encodingAesKey: aesKey, corpId, msgSignature, timestamp, nonce, encrypted };
    expect(verifyAndDecryptWeComMessage(args)).toEqual({ ok: true, plaintext: 'callback-ok' });
    expect(verifyAndDecryptWeComMessage({ ...args, msgSignature: 'f'.repeat(40) })).toEqual({
      ok: false, error: 'wecom_callback_decrypt_failed',
    });
    expect(verifyAndDecryptWeComMessage({ ...args, corpId: 'ww_wrong' })).toEqual({
      ok: false, error: 'wecom_callback_decrypt_failed',
    });
    const raw = Buffer.from(encrypted, 'base64');
    raw[raw.length - 1] = raw[raw.length - 1]! ^ 0xff;
    const badPaddingSig = createHashSha1([token, timestamp, nonce, raw.toString('base64')]);
    expect(verifyAndDecryptWeComMessage({ ...args, msgSignature: badPaddingSig, encrypted: raw.toString('base64') })).toEqual({
      ok: false, error: 'wecom_callback_decrypt_failed',
    });
  });

  it('preserves Encrypt values over 4096 chars inside a 32 KiB XML envelope and rejects oversized fields', () => {
    const aesKey = makeAesKey();
    const corpId = 'ww_corp';
    const token = 'wecom-token';
    const plaintext = 'P'.repeat(3700);
    const encrypted = encryptWeComMessage(aesKey, corpId, plaintext, Buffer.alloc(16, 9));
    expect(encrypted.length).toBeGreaterThan(4096);
    const xml = weComXml({ Encrypt: encrypted });
    expect(Buffer.byteLength(xml, 'utf8')).toBeLessThan(32768);
    const fields = extractWeComXmlFields(xml);
    expect(fields.Encrypt).toBe(encrypted);
    expect(decryptWeComMessage(aesKey, corpId, fields.Encrypt!)).toBe(plaintext);
    const timestamp = '1700000000';
    const nonce = 'nonce-1';
    const msgSignature = createHashSha1([token, timestamp, nonce, fields.Encrypt!]);
    expect(verifyAndDecryptWeComMessage({
      token, encodingAesKey: aesKey, corpId, msgSignature, timestamp, nonce, encrypted: fields.Encrypt!,
    })).toEqual({ ok: true, plaintext });

    expect(extractWeComXmlFields(weComXml({ ToUserName: 'u'.repeat(1024) })).ToUserName).toHaveLength(1024);
    expect(() => extractWeComXmlFields(weComXml({ ToUserName: 'u'.repeat(1025) }))).toThrow('wecom_xml_field_too_large');
    expect(() => extractWeComXmlFields(weComXml({ MsgId: 'm'.repeat(1025) }))).toThrow('wecom_xml_field_too_large');
  });

  it('rejects non-event MsgType, non-template_card_event Event, expired CreateTime, and XML bombs', () => {
    const bindings = [{ userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' as const }];
    const key = encodeWeComActionKey({ decision: 'approve', hostId: 'host-1', projectId: 'proj:1', expectedRevision: 4, targetId: 'help:101' })!;
    expect(key).toContain('|');
    const base = { ToUserName: 'ww_corp', FromUserName: 'u_owner', CreateTime: '1700000000', MsgType: 'event', Event: 'template_card_event', EventKey: key, AgentID: '1000002', TaskId: 'sx_task1' };
    expect(parseWeComCardCallback(weComXml({ ...base, MsgType: 'text' }), bindings, { nowSec: 1700000000 })).toEqual({ ok: false, error: 'unsupported_wecom_event' });
    expect(parseWeComCardCallback(weComXml({ ...base, Event: 'subscribe' }), bindings, { nowSec: 1700000000 })).toEqual({ ok: false, error: 'unsupported_wecom_event' });
    expect(parseWeComCardCallback(weComXml({ ...base, CreateTime: '1699999000' }), bindings, { nowSec: 1700000000 })).toEqual({ ok: false, error: 'wecom_event_expired' });
    expect(parseWeComCardCallback('<!DOCTYPE x><xml/>', bindings, { nowSec: 1700000000 })).toEqual({ ok: false, error: 'wecom_xml_forbidden_doctype' });
    expect(parseWeComCardCallback(weComXml(base), bindings, { nowSec: 1700000000, expectedAgentId: 999 })).toEqual({ ok: false, error: 'invalid_wecom_agent_id' });
  });

  it('enforces owner-only RBAC and returns canonical note for colon-bearing help target', () => {
    const key = encodeWeComActionKey({ decision: 'reject', hostId: 'host-1', projectId: 'proj:1', expectedRevision: 4, targetId: 'help:101' })!;
    const fields = { ToUserName: 'ww_corp', FromUserName: 'u_owner', CreateTime: '1700000000', MsgType: 'event', Event: 'template_card_event', EventKey: key, AgentID: '1000002', TaskId: 'sx_task1', MsgId: 'MSG.1:ok' };
    const bindings = parseWeComBindingsJson(JSON.stringify([
      { userId: 'u_owner', deviceId: 'dev-owner', role: 'owner' },
      { userId: 'u_operator', deviceId: 'dev-op', role: 'operator' },
      { userId: 'u_viewer', deviceId: 'dev-v', role: 'viewer' },
    ]));
    const parsed = parseWeComCardCallback(weComXml(fields), bindings, { nowSec: 1700000000, expectedAgentId: 1000002, expectedHostId: 'host-1', expectedProjectId: 'proj:1' });
    expect(parsed).toEqual({
      ok: true,
      eventId: 'msgid:MSG.1:ok',
      targetId: 'help:101',
      hostId: 'host-1',
      projectId: 'proj:1',
      decision: 'reject',
      expectedRevision: 4,
      actorDeviceId: 'dev-owner',
      actorRole: 'owner',
      userId: 'u_owner',
      taskId: 'sx_task1',
      note: '企业微信卡片打回',
    });
    expect(parseWeComCardCallback({ ...fields, FromUserName: 'u_operator' }, bindings, { nowSec: 1700000000 })).toEqual({ ok: false, eventId: 'msgid:MSG.1:ok', error: 'wecom_owner_role_required' });
    expect(parseWeComCardCallback({ ...fields, FromUserName: 'u_viewer' }, bindings, { nowSec: 1700000000 })).toEqual({ ok: false, eventId: 'msgid:MSG.1:ok', error: 'wecom_owner_role_required' });
    expect(parseWeComCardCallback({ ...fields, FromUserName: 'u_unknown' }, bindings, { nowSec: 1700000000 })).toEqual({ ok: false, eventId: 'msgid:MSG.1:ok', error: 'wecom_user_unauthorized' });
    expect(() => parseWeComBindingsJson('[{"userId":"u","deviceId":"d","role":"admin"}]')).toThrow('invalid_wecom_bindings');
  });

  it('derives msgid/card event IDs and generalizes BoundedEventDeduper<TOutcome>', () => {
    expect(deriveWeComEventId({ msgId: 'MSG-100', agentId: '1', fromUserName: 'u', taskId: 't', eventKey: 'k', createTime: '1' })).toBe('msgid:MSG-100');
    const cardId = deriveWeComEventId({ agentId: '1', fromUserName: 'u', taskId: 't', eventKey: 'k', createTime: '1' });
    expect(cardId).toMatch(/^card:[0-9a-f]{32}$/);
    expect(deriveWeComEventId({ msgId: 'bad msg!', agentId: '1', fromUserName: 'u', taskId: 't', eventKey: 'k', createTime: '1' })).toBe(cardId);
    const deduper = new BoundedEventDeduper<{ code: string }>({
      sanitizeOutcome: (o) => ({ code: o.code.slice(0, 4) }),
    });
    const begun = deduper.begin('evt-1', 1000);
    expect(begun.status).toBe('acquired');
    if (begun.status === 'acquired') {
      expect(deduper.commit('evt-1', { code: 'secret-long' }, begun.attemptId, 1001)).toBe(true);
    }
    const replay = deduper.begin('evt-1', 1002);
    expect(replay).toEqual({ status: 'committed', outcome: { code: 'secr' } });
    const defaultDeduper = new BoundedEventDeduper<{ code: string }>();
    const begun2 = defaultDeduper.begin('evt-2', 1000);
    if (begun2.status === 'acquired') defaultDeduper.commit('evt-2', { code: 'unchanged' }, begun2.attemptId, 1001);
    expect(defaultDeduper.begin('evt-2', 1002)).toEqual({ status: 'committed', outcome: { code: 'unchanged' } });
  });

  it('relay egress sends interactive_buttons + task_id once with zero double-retry', async () => {
    const calls: Array<Record<string, unknown>> = [];
    const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
      calls.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return new Response(JSON.stringify({ ok: false, error: 'relay_down' }), { status: 502 });
    }) as typeof fetch;
    const notifier = new WeComNotifier({
      corpId: 'ww1',
      corpSecret: 'TOP_SECRET',
      agentId: 1000002,
      toUser: 'u',
      pwaBaseUrl: 'https://example.com',
      relayEgressUrl: 'https://relay.example/egress',
      enableInteractiveButtons: true,
      requestTimeoutMs: 8000,
      fetchFn: fetchImpl,
    });
    const res = await notifier.send(helpSummary());
    expect(res).toEqual({ channel: 'wecom-app', ok: false, error: 'egress_http_502' });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ interactive_buttons: true, corp_secret: 'TOP_SECRET' });
    expect(typeof calls[0]!.task_id).toBe('string');
    expect(String(calls[0]!.task_id)).toMatch(/^sx_[0-9a-f]{16}$/);
  });

  it('direct mode builds template_card, coalesces concurrent gettoken, and caps expires_in', async () => {
    let tokenFetches = 0;
    const posts: Array<Record<string, unknown>> = [];
    const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/gettoken')) {
        tokenFetches += 1;
        return new Response(JSON.stringify({ errcode: 0, access_token: 'ACCESS_SECRET_TOKEN', expires_in: 999999 }), { status: 200 });
      }
      posts.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
      return new Response(JSON.stringify({ errcode: 0 }), { status: 200 });
    }) as typeof fetch;
    const notifier = new WeComNotifier({
      corpId: 'ww1',
      corpSecret: 'CORP_SECRET',
      agentId: 1000002,
      toUser: 'u',
      pwaBaseUrl: 'https://example.com',
      apiBaseUrl: 'https://qyapi.weixin.qq.com',
      enableInteractiveButtons: true,
      fetchFn: fetchImpl,
    });
    const [a, b] = await Promise.all([notifier.send(helpSummary()), notifier.send(helpSummary())]);
    expect([a, b]).toEqual([{ channel: 'wecom-app', ok: true }, { channel: 'wecom-app', ok: true }]);
    expect(tokenFetches).toBe(1);
    expect(posts).toHaveLength(2);
    expect(posts[0]!.msgtype).toBe('template_card');
    expect((posts[0]!.template_card as Record<string, unknown>).task_id).toBeDefined();
  });

  it('direct mode retries once on 40014/42001 with the exact same task_id and scrubs secrets', async () => {
    for (const errcode of [40014, 42001]) {
      let tokenFetches = 0;
      const tasks: string[] = [];
      const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/gettoken')) {
          tokenFetches += 1;
          return new Response(JSON.stringify({ errcode: 0, access_token: `tok_${tokenFetches}_SECRET`, expires_in: 30 }), { status: 200 });
        }
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        tasks.push(String((body.template_card as Record<string, unknown>).task_id));
        if (tokenFetches === 1) return new Response(JSON.stringify({ errcode, errmsg: 'invalid token' }), { status: 200 });
        return new Response(JSON.stringify({ errcode: 0 }), { status: 200 });
      }) as typeof fetch;
      const notifier = new WeComNotifier({
        corpId: 'ww1',
        corpSecret: 'CORP_SECRET',
        agentId: 1000002,
        toUser: 'u',
        pwaBaseUrl: 'https://example.com',
        enableInteractiveButtons: true,
        fetchFn: fetchImpl,
      });
      const res = await notifier.send(helpSummary());
      expect(res).toEqual({ channel: 'wecom-app', ok: true });
      expect(JSON.stringify(res)).not.toContain('SECRET');
      expect(tokenFetches).toBe(2);
      expect(tasks).toHaveLength(2);
      expect(tasks[0]).toBe(tasks[1]);
      expect(tasks[0]).toMatch(/^sx_[0-9a-f]{16}$/);
    }
  });

  it('gives shared gettoken an extending deadline so an earlier timeout does not abort a later caller', async () => {
    vi.useFakeTimers();
    try {
      let tokenFetches = 0;
      let gettokenSignal: AbortSignal | undefined;
      let postSignal: AbortSignal | undefined;
      const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/gettoken')) {
          tokenFetches += 1;
          gettokenSignal = init?.signal ?? undefined;
          await new Promise<void>((resolve, reject) => {
            const signal = init?.signal ?? undefined;
            if (signal?.aborted) { reject(new Error('aborted')); return; }
            const onAbort = () => { clearTimeout(timer); reject(new Error('aborted')); };
            signal?.addEventListener('abort', onAbort, { once: true });
            const timer = setTimeout(() => {
              signal?.removeEventListener('abort', onAbort);
              resolve();
            }, 150);
          });
          return new Response(JSON.stringify({ errcode: 0, access_token: 'tok_1', expires_in: 7200 }), { status: 200 });
        }
        postSignal = init?.signal ?? undefined;
        return new Response(JSON.stringify({ errcode: 0 }), { status: 200 });
      }) as typeof fetch;
      const notifier = new WeComNotifier({
        corpId: 'ww1',
        corpSecret: 'CORP_SECRET',
        agentId: 1000002,
        toUser: 'u',
        pwaBaseUrl: 'https://example.com',
        requestTimeoutMs: 120,
        fetchFn: fetchImpl,
      });
      const started = Date.now();
      const earlier = notifier.send(helpSummary());
      await vi.advanceTimersByTimeAsync(50);
      const later = notifier.send(helpSummary());
      await vi.advanceTimersByTimeAsync(70);
      await expect(earlier).resolves.toEqual({ channel: 'wecom-app', ok: false, error: 'wecom_timeout' });
      expect(Date.now() - started).toBeLessThan(145);
      expect(gettokenSignal?.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(30);
      await expect(later).resolves.toEqual({ channel: 'wecom-app', ok: true });
      expect(tokenFetches).toBe(1);
      expect(postSignal?.aborted).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it('releases an orphaned refresh promptly when gettoken ignores AbortSignal and never caches its stale token', async () => {
    vi.useFakeTimers();
    try {
      let tokenFetches = 0;
      const postedTokens: string[] = [];
      let resolveFirstToken!: (res: Response) => void;
      const firstTokenPromise = new Promise<Response>((r) => { resolveFirstToken = r; });
      const fetchImpl = (async (input: string | URL | Request) => {
        const url = String(input);
        if (url.includes('/gettoken')) {
          tokenFetches += 1;
          if (tokenFetches === 1) return firstTokenPromise; // ignores init?.signal and never settles on its own
          return new Response(JSON.stringify({ errcode: 0, access_token: 'fresh_token', expires_in: 7200 }), { status: 200 });
        }
        postedTokens.push(new URL(url).searchParams.get('access_token') ?? '');
        return new Response(JSON.stringify({ errcode: 0 }), { status: 200 });
      }) as typeof fetch;
      const notifier = new WeComNotifier({
        corpId: 'ww1',
        corpSecret: 'CORP_SECRET',
        agentId: 1000002,
        toUser: 'u',
        pwaBaseUrl: 'https://example.com',
        requestTimeoutMs: 40,
        fetchFn: fetchImpl,
      });
      const firstPromise = notifier.send(helpSummary());
      await vi.advanceTimersByTimeAsync(45);
      await expect(firstPromise).resolves.toEqual({ channel: 'wecom-app', ok: false, error: 'wecom_timeout' });
      // Caller 2 succeeds while Call #1 is still unresolved: inFlightRefresh was released independently.
      await expect(notifier.send(helpSummary())).resolves.toEqual({ channel: 'wecom-app', ok: true });
      expect(tokenFetches).toBe(2);
      expect(postedTokens).toEqual(['fresh_token']);
      // Late resolution of the orphaned Call #1 must never pollute the cached token.
      resolveFirstToken(new Response(JSON.stringify({ errcode: 0, access_token: 'stale_token', expires_in: 7200 }), { status: 200 }));
      await vi.advanceTimersByTimeAsync(0);
      await expect(notifier.send(helpSummary())).resolves.toEqual({ channel: 'wecom-app', ok: true });
      expect(tokenFetches).toBe(2);
      expect(postedTokens).toEqual(['fresh_token', 'fresh_token']);
    } finally {
      vi.useRealTimers();
    }
  });

  it('waitWithSignal respects each caller deadline without cancelling the shared work', async () => {
    let release!: (value: string) => void;
    const shared = new Promise<string>((resolve) => { release = resolve; });
    const short = new AbortController();
    const long = new AbortController();
    const shortWait = waitWithSignal(shared, short.signal);
    const longWait = waitWithSignal(shared, long.signal);
    short.abort();
    await expect(shortWait).rejects.toThrow('wecom_timeout');
    release('shared-token');
    await expect(longWait).resolves.toBe('shared-token');
  });

  it('staggered 40014/42001 for the same token share one refresh with only 2 gettoken calls', async () => {
    const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(1700000000000);
    try {
      let tokenFetches = 0;
      let badPostCount = 0;
      const observedErrcodes: number[] = [];
      const posts: Array<{ token: string; taskId: string }> = [];
      const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        if (url.includes('/gettoken')) {
          tokenFetches += 1;
          return new Response(JSON.stringify({ errcode: 0, access_token: `tok_${tokenFetches}`, expires_in: 7200 }), { status: 200 });
        }
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        const token = new URL(url).searchParams.get('access_token') ?? '';
        const taskId = String((body.template_card as Record<string, unknown>).task_id);
        posts.push({ token, taskId });
        if (token === 'tok_1') {
          const ordinal = ++badPostCount;
          await new Promise((resolve) => setTimeout(resolve, ordinal === 1 ? 10 : 60));
          const errcode = ordinal === 1 ? 40014 : 42001;
          observedErrcodes.push(errcode);
          return new Response(JSON.stringify({ errcode, errmsg: 'invalid token' }), { status: 200 });
        }
        return new Response(JSON.stringify({ errcode: 0 }), { status: 200 });
      }) as typeof fetch;
      const notifier = new WeComNotifier({
        corpId: 'ww1',
        corpSecret: 'CORP_SECRET',
        agentId: 1000002,
        toUser: 'u',
        pwaBaseUrl: 'https://example.com',
        enableInteractiveButtons: true,
        fetchFn: fetchImpl,
      });
      const [a, b] = await Promise.all([notifier.send(helpSummary()), notifier.send(helpSummary())]);
      expect(a).toEqual({ channel: 'wecom-app', ok: true });
      expect(b).toEqual({ channel: 'wecom-app', ok: true });
      expect(tokenFetches).toBe(2);
      expect(posts).toHaveLength(4);
      expect(observedErrcodes).toEqual([40014, 42001]);
      const tokensByTask = new Map<string, string[]>();
      for (const post of posts) {
        const seen = tokensByTask.get(post.taskId) ?? [];
        seen.push(post.token);
        tokensByTask.set(post.taskId, seen);
      }
      expect(tokensByTask.size).toBe(2);
      for (const [taskId, tokens] of tokensByTask) {
        expect(taskId).toMatch(/^sx_[0-9a-f]{16}$/);
        expect(tokens).toEqual(['tok_1', 'tok_2']);
      }
    } finally {
      nowSpy.mockRestore();
    }
  });
});

function createHashSha1(parts: string[]): string {
  return createHash('sha1').update([...parts].sort().join(''), 'utf8').digest('hex');
}
