import { describe, expect, it } from 'vitest';
import {
  BoundedEventDeduper,
  buildFeishuCardActionToast,
  buildFeishuCardPayload,
  buildFeishuDataResponseFrame,
  buildFeishuPingFrame,
  buildFeishuPongFrame,
  decodeFeishuFrame,
  encodeFeishuFrame,
  extractFeishuServiceId,
  FeishuAppNotifier,
  FeishuChunkAssembler,
  FeishuWebhookNotifier,
  getFeishuHeader,
  NotificationDispatcher,
  parseFeishuBindingsJson,
  parseFeishuCardAction,
  parseFeishuCardCallback,
  parseFeishuWsEndpointResponse,
  WeComNotifier,
  type FeishuActionOutcome,
  type FeishuOpenIdBinding,
  type FeishuPbFrame,
  type NotifySummary,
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
