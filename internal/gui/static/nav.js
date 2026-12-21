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
