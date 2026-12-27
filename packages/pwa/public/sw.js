self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.pathname.includes('/api/') || url.pathname.includes('/synodx-relay/')) {
    event.respondWith(fetch(event.request));
  }
});

self.addEventListener('push', (event) => {
  const data = event.data ? event.data.json() : {};
  const title = data.title || 'SynodX 状态提醒';
  const body = data.summary || '请打开控制台处理待办';
  const fragment = data.deep_link_fragment || '#/approvals';
  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      tag: data.target_id || 'synodx-alert',
      data: { fragment },
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const fragment = (event.notification.data && event.notification.data.fragment) || '#/approvals';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ('focus' in client) {
          client.focus();
          client.postMessage({ type: 'synodx_navigate', fragment });
          return;
        }
      }
      return self.clients.openWindow('./' + fragment);
    }),
  );
});
