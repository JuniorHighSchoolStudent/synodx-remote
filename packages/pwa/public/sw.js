const NO_STORE_PATH_TOKENS = [
  '/api/',
  '/ws',
  '/synodx-relay/',
  '/metrics',
  '/health',
  '/egress/',
  '/callback/',
];
const SAFE_FRAGMENT_RE = /^#\/(?:approvals|feed|tasks|events)(?:\/[A-Za-z0-9._:-]{1,128})?$/;
const DEFAULT_FRAGMENT = '#/approvals';
const NAV_MESSAGE_SCHEMA = 'synodx-sw-nav/1';

function shouldBypassCache(pathname) {
  return NO_STORE_PATH_TOKENS.some((token) => pathname.includes(token));
}

function safeFragment(raw) {
  if (typeof raw !== 'string') return DEFAULT_FRAGMENT;
  const trimmed = raw.trim();
  if (trimmed.length > 160 || trimmed.includes('..') || trimmed.includes('://') || /\s/.test(trimmed)) {
    return DEFAULT_FRAGMENT;
  }
  return SAFE_FRAGMENT_RE.test(trimmed) ? trimmed : DEFAULT_FRAGMENT;
}

function safeText(value, fallback, maxLength) {
  if (typeof value !== 'string') return fallback;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, maxLength) : fallback;
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (shouldBypassCache(url.pathname)) {
    event.respondWith(fetch(event.request, { cache: 'no-store' }));
  }
});

self.addEventListener('push', (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = {};
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) data = {};
  const title = safeText(data.title, 'SynodX 状态提醒', 120);
  const body = safeText(data.summary, '请打开控制台处理待办', 300);
  const tag = safeText(data.target_id, 'synodx-alert', 128);
  const fragment = safeFragment(data.deep_link_fragment);
  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      tag,
      data: { fragment },
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const fragment = safeFragment(event.notification.data && event.notification.data.fragment);
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: false }).then((clients) => {
      const scope = self.registration.scope;
      const target = clients.find((client) => typeof client.url === 'string' && client.url.startsWith(scope));
      if (target) {
        if (typeof target.focus === 'function') {
          Promise.resolve(target.focus()).catch(() => undefined);
        }
        target.postMessage({ schema: NAV_MESSAGE_SCHEMA, type: 'synodx_navigate', fragment });
        return undefined;
      }
      return self.clients.openWindow(new URL(fragment, scope).href);
    }),
  );
});
