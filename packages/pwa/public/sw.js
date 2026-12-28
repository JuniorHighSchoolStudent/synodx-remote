const NO_STORE_PATH_TOKENS = [
  '/api/',
  '/ws',
  '/synodx-relay/',
  '/metrics',
  '/health',
  '/egress/',
  '/callback/',
];
const MAX_DEEP_LINK_FRAGMENT_LENGTH = 320;
const PATH_OR_SECRET_TEST_RE = /(?:[A-Za-z]:\\[^\s]+|\/(?:Users|home|etc|var|root)\/[^\s]+|Bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{12,}|```[\s\S]*```)/;
const SAFE_HOST_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SAFE_PROJECT_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const SAFE_TARGET_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const DEFAULT_FRAGMENT = '#/approvals';
const NAV_MESSAGE_SCHEMA = 'synodx-sw-nav/1';

function shouldBypassCache(pathname) {
  return NO_STORE_PATH_TOKENS.some((token) => pathname.includes(token));
}

function isSafeFragmentId(value, re) {
  return typeof value === 'string'
    && value === value.trim()
    && re.test(value)
    && !PATH_OR_SECRET_TEST_RE.test(value);
}

function canonicalFragmentOrNull(trimmed) {
  if (!trimmed || trimmed.startsWith('#pair=') || trimmed.includes('..') || trimmed.includes('://')) return null;
  if (trimmed.length > MAX_DEEP_LINK_FRAGMENT_LENGTH || /\s/.test(trimmed)) return null;
  if (PATH_OR_SECRET_TEST_RE.test(trimmed) || !trimmed.startsWith('#/')) return null;
  const segments = trimmed.slice(2).split('/');
  if (segments.some((segment) => segment.length === 0)) return null;
  const [first, second, third, fourth, fifth, sixth] = segments;
  if (first === 'feed' || first === 'connect') return segments.length === 1 ? trimmed : null;
  if (first === 'approvals') {
    if (segments.length === 1) return trimmed;
    if (segments.length === 2 && isSafeFragmentId(second, SAFE_TARGET_ID_RE)) return trimmed;
    return null;
  }
  if (first !== 'hosts' || !isSafeFragmentId(second, SAFE_HOST_ID_RE)) return null;
  if (third === 'feed' && segments.length === 3) return trimmed;
  if (third === 'approvals') {
    if (segments.length === 3) return trimmed;
    if (segments.length === 4 && isSafeFragmentId(fourth, SAFE_TARGET_ID_RE)) return trimmed;
    return null;
  }
  if (third === 'projects' && isSafeFragmentId(fourth, SAFE_PROJECT_ID_RE)) {
    if (fifth === 'feed' && segments.length === 5) return trimmed;
    if (fifth === 'approvals' && segments.length === 5) return trimmed;
    if (fifth === 'approvals' && segments.length === 6 && isSafeFragmentId(sixth, SAFE_TARGET_ID_RE)) return trimmed;
  }
  return null;
}

function safeFragment(raw) {
  if (typeof raw !== 'string') return DEFAULT_FRAGMENT;
  return canonicalFragmentOrNull(raw.trim()) ?? DEFAULT_FRAGMENT;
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
