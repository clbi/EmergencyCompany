"use strict";
// Shows who is signed in, with a link to sign out.
fetch("api/me").then((r) => (r.ok ? r.json() : null)).then((me) => {
  if (!me) return;
  const el = document.getElementById("me");
  el.textContent = "Signed in as " + me.user;
  const a = document.createElement("a");
  a.href = "logout";
  a.textContent = "Sign out";
  el.append(a);
});
// Shows on every page that a new version waits (ADR 0033).
fetch("api/updates/summary").then((r) => (r.ok ? r.json() : null)).then((u) => {
  const link = document.querySelector('nav a[href="updates.html"]');
  if (!u || !link || !(u.available || u.running)) return;
  const badge = document.createElement("span");
  badge.className = "badge";
  badge.textContent = u.running ? "updating" : "new version";
  if (u.available) badge.title = u.available;
  link.append(" ", badge);
});
