// The doorbell. It shows one notification with no details: the gate sends
// none, on purpose. Opening it brings the page to the front.
"use strict";
// a newer bell.js takes over at once: nothing here waits for a page to close
self.addEventListener("install", () => { self.skipWaiting(); });
self.addEventListener("push", (event) => {
  // The time is noted in this browser only, for the page's line "this browser
  // last got a ring". Noting it must never stand in the way of the notification.
  const noted = caches.open("gate-bell")
    .then((c) => c.put("/last-ring", new Response(String(Date.now()))))
    .catch(() => {});
  event.waitUntil(Promise.all([noted, self.registration.showNotification("Chuck gate", {
    // Fixed words, the same for every ring: the gate sends no details. They
    // say who rings and what to do (the first words read like an advert to
    // the phone's browser, which marked them "possible spam" at the trial).
    body: "A request or notice is waiting for you. Open the gate's page to see it.", tag: "gate", renotify: true,
  })]));
});
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({ type: "window" }).then((list) => {
    for (const c of list) { if ("focus" in c) { return c.focus(); } }
    return self.clients.openWindow("/");
  }));
});
