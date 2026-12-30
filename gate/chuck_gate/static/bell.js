// The doorbell. It shows one notification with no details: the gate sends
// none, on purpose. Opening it brings the page to the front.
"use strict";
self.addEventListener("push", (event) => {
  event.waitUntil(self.registration.showNotification("Gate", {
    body: "Something is waiting on the page.", tag: "gate", renotify: true,
  }));
});
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({ type: "window" }).then((list) => {
    for (const c of list) { if ("focus" in c) { return c.focus(); } }
    return self.clients.openWindow("/");
  }));
});
