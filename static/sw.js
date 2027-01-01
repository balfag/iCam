// Service worker больше не используется: вероятно, с недоверенным сертификатом Safari уходил
// в бесконечную перезагрузку. Этот файл удаляет копию, установленную раньше.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) await caches.delete(key);
    await self.registration.unregister();
  })());
});
