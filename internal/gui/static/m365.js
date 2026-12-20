"use strict";
const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

function link(url, text) {
  return /^https:\/\//.test(url || "") ? el("a", { href: url, rel: "noopener", target: "_blank" }, text || url) : (text || url || "");
}

function fact(name, value) {
  return [el("dt", {}, name), el("dd", {}, value || "–")];
}

const purposes = { Email: "E-post", OfficeCommunicationsOnline: "Teams", Intune: "Windows (Entra ID och Intune)", Verifiering: "Verifiering" };

let timer = null;

async function load() {
  clearTimeout(timer);
  let s;
  try {
    const r = await fetch("api/m365");
    if (!r.ok) throw new Error(r.statusText);
    s = await r.json();
  } catch (e) {
    $("main").hidden = true;
    $("status").textContent = "Kunde inte hämta läget: " + e.message;
    $("status").className = "conn down";
    timer = setTimeout(load, 5000);
    return;
  }
  $("status").className = "conn";
  $("main").hidden = false;
  if (!s.enabled) {
    $("status").textContent = "Microsoft 365 är inte valt. Det väljs i planen under ”Microsoft 365 (tillval)”.";
  } else if (!s.clientId) {
    $("status").textContent = "Dirigenten är inte ansluten till någon tenant än.";
  } else {
    $("status").textContent = s.lastSync ? "Senast synkad " + new Date(s.lastSync).toLocaleString("sv-SE") : "Ansluten";
  }

  const login = $("login");
  login.hidden = !s.login;
  if (s.login) {
    login.replaceChildren(
      el("label", {}, "Logga in som global administratör"),
      el("p", {}, "Öppna ", link(s.login.url), " och skriv koden ", el("strong", { class: "pw" }, s.login.code), "."),
      el("p", { class: "help" }, "Koden gäller till " + new Date(s.login.expires).toLocaleTimeString("sv-SE", { hour: "2-digit", minute: "2-digit" }) + ". Sidan uppdateras när inloggningen är klar."));
  }

  $("tenant").replaceChildren(
    ...fact("Tenant", s.tenant),
    ...fact("Administratör", s.adminUpn),
    ...fact("Domän", s.domain ? s.domain + (s.verified ? " (verifierad)" : " (inte verifierad än)") : ""),
    ...fact("Licens", s.skuName || (s.usageLocation ? "Ingen licens" : "")),
    ...fact("Inloggning", !s.usageLocation ? "" : s.federated ? "Passkey via " + s.idp : s.passkey ? "Passkey (domänen federeras i planen)" : "Lösenord hos Microsoft"),
    ...fact("Dirigentens app", s.clientId));

  const recs = [...(s.verifyRecord && !s.verified ? [s.verifyRecord] : []), ...(s.records || [])];
  $("dns-card").hidden = recs.length === 0;
  $("dns").tBodies[0].replaceChildren(...recs.map((r) =>
    el("tr", {}, el("td", {}, r.name), el("td", {}, r.type), el("td", { class: "mono" }, r.value), el("td", {}, purposes[r.purpose] || r.purpose || ""))));

  const users = s.users || [];
  $("users-card").hidden = !s.verified;
  const gone = (u) => u.action.includes("katalogen") || u.action === "borttagen";
  $("users-help-pw").hidden = !!s.passkey;
  $("users-help-pk").hidden = !s.passkey;
  $("print").hidden = !!s.passkey;
  $("pw-head").textContent = s.passkey ? "" : "Startlösenord";
  $("users").tBodies[0].replaceChildren(...users.map((u) =>
    el("tr", { class: u.error ? "bad" : (gone(u) ? "disabled" : "") },
      el("td", {}, u.upn),
      el("td", {}, u.error ? u.action + ": " + u.error : u.action),
      el("td", {}, u.licensed ? "ja" : "nej"),
      el("td", { class: "mono" }, u.password || ""),
      el("td", {}, u.action === "spärrad, borttagen ur katalogen"
        ? el("button", { onclick: () => removeUser(u) }, "Ta bort i Microsoft 365") : ""))));
  const busy = !!s.syncing;
  $("sync").disabled = busy;
  $("sync-status").textContent = busy ? "Synkar: " + (s.syncMessage || "") : (s.syncError ? "Synken misslyckades: " + s.syncError : "");
  $("sync-status").className = s.syncError && !busy ? "err" : "help";

  const teams = s.teams || [];
  $("teams-card").hidden = teams.length === 0;
  $("teams").tBodies[0].replaceChildren(...teams.map((t) =>
    el("tr", {}, el("td", {}, t.name), el("td", {}, t.mail || ""), el("td", {}, link(t.siteUrl, t.siteUrl ? "Öppna" : "skapas…")))));

  timer = setTimeout(load, busy || s.login ? 2000 : 15000);
}

$("sync").addEventListener("click", async () => {
  $("sync").disabled = true;
  const r = await fetch("api/m365/synk", { method: "POST" });
  if (!r.ok) $("sync-status").textContent = (await r.json().catch(() => ({}))).error || "Kunde inte starta synken";
  load();
});
async function removeUser(u) {
  if (!window.confirm("Ta bort " + u.upn + " i Microsoft 365? E-post och filer försvinner. Microsoft kan återställa kontot i 30 dagar.")) return;
  const r = await fetch("api/m365/anvandare/" + encodeURIComponent(u.uid) + "/ta-bort", { method: "POST" });
  if (!r.ok) {
    $("sync-status").textContent = "Kunde inte ta bort " + u.upn + ": " + ((await r.json().catch(() => ({}))).error || r.statusText);
    $("sync-status").className = "err";
    return;
  }
  load();
}
$("print").addEventListener("click", () => window.print());
load();
