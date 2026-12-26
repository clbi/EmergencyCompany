// The service worker shows the notifications. It runs also when the chat is
// closed, and is woken by a push message from the server or by the page.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

async function show(n) {
  const tag = n.channel ? "channel-" + n.channel : "chat";
  // The open page and the server may both tell about a message. The second one
  // must not sound again, but a push message has to show something, or the
  // browser takes away the permission.
  const had = (await self.registration.getNotifications({ tag })).find((x) => n.channel && x.data?.message >= n.message);
  const { title, body } = had || n;
  await self.registration.showNotification(title, { body, tag, data: had ? had.data : { channel: n.channel, message: n.message },
    icon: "/static/icon-192.png", badge: "/static/badge.png", renotify: !had, silent: !!had });
}

self.addEventListener("push", (e) => {
  let n = {};
  try { n = e.data.json(); } catch { /* shown as below */ }
  e.waitUntil(show({ ...n, title: n.title || "The chat", body: n.body || "Something has happened in the chat" }));
});

self.addEventListener("message", (e) => e.waitUntil(show(e.data)));

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const { channel, message } = e.notification.data || {};
  e.waitUntil((async () => {
    const pages = (await self.clients.matchAll({ type: "window" })).filter((c) => /^\/($|channels\/|people\/)/.test(new URL(c.url).pathname));
    const page = pages.find((c) => c.visibilityState === "visible") || pages[0];
    if (!page) return self.clients.openWindow(channel ? `/channels/${channel}#m${message}` : "/");
    await page.focus();
    if (channel) page.postMessage({ channel, message });
  })());
});
