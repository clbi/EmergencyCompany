"use strict";
// Visar vem som är inloggad, med länk för att logga ut.
fetch("api/me").then((r) => (r.ok ? r.json() : null)).then((me) => {
  if (!me) return;
  const el = document.getElementById("me");
  el.textContent = "Inloggad som " + me.user;
  const a = document.createElement("a");
  a.href = "logout";
  a.textContent = "Logga ut";
  el.append(a);
});
