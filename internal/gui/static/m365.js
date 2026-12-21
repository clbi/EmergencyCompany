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

const purposes = { Email: "Email", OfficeCommunicationsOnline: "Teams", Intune: "Windows (Entra ID and Intune)", Verifiering: "Verification" };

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
    $("status").textContent = "Could not get the status: " + e.message;
    $("status").className = "conn down";
    timer = setTimeout(load, 5000);
    return;
  }
  $("status").className = "conn";
  $("main").hidden = false;
  if (!s.enabled) {
    $("status").textContent = "Microsoft 365 is not chosen. It is chosen in the plan step “Microsoft 365: choice”.";
  } else if (!s.clientId) {
    $("status").textContent = "The conductor is not connected to a tenant yet.";
  } else {
    $("status").textContent = s.lastSync ? "Last synced " + new Date(s.lastSync).toLocaleString("en-GB") : "Connected";
  }

  const login = $("login");
  login.hidden = !s.login;
  if (s.login) {
    login.replaceChildren(
      el("label", {}, "Sign in as global administrator"),
      el("p", {}, "Open ", link(s.login.url), " and enter the code ", el("strong", { class: "pw" }, s.login.code), "."),
      el("p", { class: "help" }, "The code is valid until " + new Date(s.login.expires).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }) + ". The page refreshes when the sign-in is done."));
  }

  $("tenant").replaceChildren(
    ...fact("Tenant", s.tenant),
    ...fact("Administrator", s.adminUpn),
    ...fact("Domain", s.domain ? s.domain + (s.verified ? " (verified)" : " (not verified yet)") : ""),
    ...fact("Licence", s.skuName || (s.usageLocation ? "No licence" : "")),
    ...fact("Sign-in", !s.usageLocation ? "" : s.federated ? "Passkey via " + s.idp : s.passkey ? "Passkey (the domain is federated in the plan)" : "Password at Microsoft"),
    ...fact("Conductor app", s.clientId));

  const recs = [...(s.verifyRecord && !s.verified ? [s.verifyRecord] : []), ...(s.records || [])];
  $("dns-card").hidden = recs.length === 0;
  $("dns").tBodies[0].replaceChildren(...recs.map((r) =>
    el("tr", {}, el("td", {}, r.name), el("td", {}, r.type), el("td", { class: "mono" }, r.value), el("td", {}, purposes[r.purpose] || r.purpose || ""))));

  const users = s.users || [];
  $("users-card").hidden = !s.verified;
  const gone = (u) => u.action.includes("directory") || u.action === "deleted";
  $("users-help-pw").hidden = !!s.passkey;
  $("users-help-pk").hidden = !s.passkey;
  $("print").hidden = !!s.passkey;
  $("pw-head").textContent = s.passkey ? "" : "Initial password";
  $("users").tBodies[0].replaceChildren(...users.map((u) =>
    el("tr", { class: u.error ? "bad" : (gone(u) ? "disabled" : "") },
      el("td", {}, u.upn),
      el("td", {}, u.error ? u.action + ": " + u.error : u.action),
      el("td", {}, u.licensed ? "yes" : "no"),
      el("td", { class: "mono" }, u.password || ""),
      el("td", {}, u.action === "blocked, removed from the directory"
        ? el("button", { onclick: () => removeUser(u) }, "Delete in Microsoft 365") : ""))));
  const busy = !!s.syncing;
  $("sync").disabled = busy;
  $("sync-status").textContent = busy ? "Syncing: " + (s.syncMessage || "") : (s.syncError ? "The sync failed: " + s.syncError : "");
  $("sync-status").className = s.syncError && !busy ? "err" : "help";

  const teams = s.teams || [];
  $("teams-card").hidden = teams.length === 0;
  $("teams").tBodies[0].replaceChildren(...teams.map((t) =>
    el("tr", {}, el("td", {}, t.name), el("td", {}, t.mail || ""), el("td", {}, link(t.siteUrl, t.siteUrl ? "Open" : "being created…")))));

  timer = setTimeout(load, busy || s.login ? 2000 : 15000);
}

$("sync").addEventListener("click", async () => {
  $("sync").disabled = true;
  const r = await fetch("api/m365/synk", { method: "POST" });
  if (!r.ok) $("sync-status").textContent = (await r.json().catch(() => ({}))).error || "Could not start the sync";
  load();
});
async function removeUser(u) {
  if (!window.confirm("Delete " + u.upn + " in Microsoft 365? Email and files disappear. Microsoft can restore the account for 30 days.")) return;
  const r = await fetch("api/m365/anvandare/" + encodeURIComponent(u.uid) + "/ta-bort", { method: "POST" });
  if (!r.ok) {
    $("sync-status").textContent = "Could not delete " + u.upn + ": " + ((await r.json().catch(() => ({}))).error || r.statusText);
    $("sync-status").className = "err";
    return;
  }
  load();
}
$("print").addEventListener("click", () => window.print());
load();
