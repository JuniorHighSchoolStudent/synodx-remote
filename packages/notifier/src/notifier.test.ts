import { describe, expect, it } from 'vitest';
import {
  FeishuWebhookNotifier,
  NotificationDispatcher,
  parseFeishuCardAction,
  WeComNotifier,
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
