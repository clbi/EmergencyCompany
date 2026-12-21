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

function when(t) {
  if (!t || t.startsWith("0001")) return "aldrig";
  const d = new Date(t);
  const min = Math.round((Date.now() - d) / 60000);
  if (min < 1) return "nyss";
  if (min < 60) return min + " min sedan";
  return d.toLocaleString("sv-SE", { dateStyle: "short", timeStyle: "short" });
}

// Öppna loggar och påbörjade koder ska inte försvinna när sidan uppdateras.
const openLogs = new Set();
let candidateKey = "";
let timer = null;
// Visade hemligheter (administratörslösenord, BitLocker-nycklar) per dator.
const shownSecrets = new Map();

// secretsButton visar eller döljer datorns hemligheter på en egen rad.
function secretsButton(c) {
  if (!c.report || (!c.report.localAdmin && !c.report.bitlocker)) return "–";
  const shown = shownSecrets.has(c.id);
  return el("button", { type: "button", onclick: async () => {
    if (shown) { shownSecrets.delete(c.id); load(); return; }
    try {
      const r = await fetch(`api/datorer/klienter/${encodeURIComponent(c.id)}/hemligheter`);
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || r.statusText);
      shownSecrets.set(c.id, j);
    } catch (e) {
      shownSecrets.set(c.id, [{ kind: "", name: "Kunde inte hämta", secret: e.message }]);
    }
    load();
  } }, shown ? "Dölj" : "Visa");
}

function secretsRow(c, cols) {
  const list = shownSecrets.get(c.id);
  if (!list) return null;
  const label = (x) => x.kind === "bitlocker" ? `BitLocker-nyckel (${x.name})` : x.kind === "admin" ? `Lösenord för ${x.name}` : x.name;
  return el("tr", {}, el("td", { colspan: cols },
    ...(list.length ? list : [{ name: "Inga sparade hemligheter än", secret: "" }]).map((x) =>
      el("div", {}, label(x) + (x.secret ? ": " : ""), el("span", { class: "mono" }, x.secret),
        x.updated ? el("span", { class: "help" }, " (" + when(x.updated) + ")") : null))));
}

async function showLog(host, name, box) {
  box.textContent = "hämtar loggen…";
  try {
    const r = await fetch(`api/datorer/vardar/${encodeURIComponent(host)}/tjanster/${encodeURIComponent(name)}/logg?rader=200`);
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    box.textContent = j.text.trim() || "(loggen är tom)";
    box.scrollTop = box.scrollHeight;
  } catch (e) {
    box.textContent = "Kunde inte hämta loggen: " + e.message;
  }
}

function workloadRow(h, w) {
  const key = h.name + "/" + w.name;
  const box = el("pre", { class: "log" });
  const logRow = el("tr", {}, el("td", { colspan: 4 }, box));
  logRow.hidden = !openLogs.has(key);
  const btn = el("button", { type: "button", onclick: () => {
    if (openLogs.has(key)) { openLogs.delete(key); logRow.hidden = true; btn.textContent = "Visa logg"; return; }
    openLogs.add(key); logRow.hidden = false; btn.textContent = "Dölj logg"; showLog(h.name, w.name, box);
  } }, openLogs.has(key) ? "Dölj logg" : "Visa logg");
  if (openLogs.has(key)) showLog(h.name, w.name, box);
  const state = w.state === "running" ? "kör" : (w.detail || w.state);
  const bad = w.state !== "running" || w.restarts > 0;
  const row = el("tr", { class: bad ? "bad" : "" },
    el("td", {}, w.name), el("td", {}, w.kind === "vm" ? "VM" : "container"),
    el("td", {}, state + (w.restarts ? `, omstartad ${w.restarts} gång(er)` : "")),
    el("td", { class: "actions" }, w.kind === "vm" ? null : btn));
  return [row, logRow];
}

// Säkerhetsuppdateringarna på dirigent och värdar (ADR 0021).
function updatesFacts(u, maintenance) {
  if (!u) return [];
  if (!u.apt) return [el("dt", {}, "Uppdateringar"), el("dd", { class: "err" }, "installerad från ett äldre USB-minne utan apt; installera om för att få säkerhetsuppdateringar")];
  const old = !u.lastUpgrade || Date.now() - new Date(u.lastUpgrade) > 72 * 3600000;
  const out = [el("dt", {}, "Uppdateringar"), el("dd", { class: old ? "err" : "" }, "säkerhetsuppdateringar " + (u.lastUpgrade ? when(u.lastUpgrade) : "aldrig installerade") + (old ? " (för gammalt, kontrollera internetanslutningen)" : ""))];
  if (u.pendingWorkloads && u.pendingWorkloads.length) {
    const at = maintenance ? new Date(maintenance).toLocaleString("sv-SE", { weekday: "long", hour: "2-digit", minute: "2-digit" }) : "i underhållsfönstret";
    out.push(el("dt", {}, "Ny version"), el("dd", {}, `${u.pendingWorkloads.join(", ")} startas om ${at}`));
  }
  if (u.kernel) {
    // Kärnan från releasen (issue #146). Startade den inte gick systemd-boot
    // tillbaka till den förra.
    const failed = u.kernelInstalled && u.kernelInstalled !== u.kernel && !u.rebootRequired;
    out.push(el("dt", {}, "Kärna"), el("dd", { class: failed ? "err" : "" },
      u.kernel + (failed ? ` (${u.kernelInstalled} startade inte, maskinen gick tillbaka till den förra kärnan)` : "") +
      (u.rebootRequired && u.kernelInstalled && u.kernelInstalled !== u.kernel ? `, ${u.kernelInstalled} startas vid omstarten` : "")));
  }
  if (u.rebootRequired) {
    const at = maintenance ? new Date(maintenance).toLocaleString("sv-SE", { weekday: "long", hour: "2-digit", minute: "2-digit" }) : "i underhållsfönstret";
    out.push(el("dt", {}, "Omstart"), el("dd", {}, `väntar, görs ${at}` + (u.rebootPackages && u.rebootPackages.length ? ` (${u.rebootPackages.join(", ")})` : "")));
  }
  return out;
}

function renderConductor(c) {
  const at = c.maintenance ? new Date(c.maintenance).toLocaleString("sv-SE", { weekday: "long", hour: "2-digit", minute: "2-digit" }) : "i underhållsfönstret";
  let release = c.releaseError ? `kan inte hämta: ${c.releaseError}` : (c.checked ? `senast kontrollerad ${when(c.checked)}` : "inte kontrollerad än");
  if (c.available) release = `${c.available} är hämtad och installeras ${at}` + (c.availableKernel ? `, med kärnan ${c.availableKernel}` : "");
  $("conductor").replaceChildren(el("dl", { class: "facts" },
    el("dt", {}, "Version"), el("dd", {}, c.version || "–"),
    el("dt", {}, "Ny version"), el("dd", { class: c.releaseError && !c.available ? "err" : "" }, release),
    ...updatesFacts(c.updates, c.maintenance)));
}

let maintenanceAt = null;
// agentVersion är dirigentens version; klientagenterna uppdateras till den.
let agentVersion = "";

function renderHosts(hosts) {
  const root = $("hosts");
  root.replaceChildren();
  if (!hosts.length) {
    root.append(el("p", {}, "Ingen värd är parad än. Den första paras i planens steg Para ihop värd."));
    return;
  }
  for (const h of hosts) {
    const facts = el("dl", { class: "facts" },
      el("dt", {}, "Adress"), el("dd", { class: "mono" }, h.addr),
      el("dt", {}, "Roll"), el("dd", {}, h.router ? "router, kör planens tjänster" : "extra värd"),
      el("dt", {}, "Status"), el("dd", { class: h.online ? "" : "err" }, h.online ? "svarar" : (h.error || "svarar inte")));
    if (h.info) {
      facts.append(el("dt", {}, "Maskin"), el("dd", {}, `${h.info.cpus} CPU, ${Math.round(h.info.memoryMB / 1024)} GB minne, kan köra ${(h.info.kinds || []).map((k) => k === "vm" ? "VM:ar" : "containrar").join(" och ")}`));
      facts.append(el("dt", {}, "Version"), el("dd", {}, h.info.version || "–"));
      facts.append(...updatesFacts(h.info.updates, maintenanceAt));
    }
    if (h.online && h.error) facts.append(el("dt", {}, "Fel"), el("dd", { class: "err" }, h.error));
    if (h.note) facts.append(el("dt", {}, "Senaste"), el("dd", {}, h.note));
    facts.append(el("dt", {}, "Parad"), el("dd", {}, when(h.paired)));
    const table = el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "Tjänst"), el("th", {}, "Typ"), el("th", {}, "Läge"), el("th", {}))));
    const body = el("tbody");
    for (const w of h.workloads) body.append(...workloadRow(h, w));
    table.append(body);
    root.append(el("h3", {}, h.name), facts, h.workloads.length ? table : el("p", { class: "help" }, h.online ? "Inga tjänster på värden än." : null));
  }
}

function renderCandidates(cands) {
  const key = cands.map((c) => c.addr).join(",");
  // Rita inte om medan teknikern skriver in en kod.
  if (key === candidateKey) return;
  candidateKey = key;
  const root = $("candidates");
  root.replaceChildren();
  if (!cands.length) {
    root.append(el("p", {}, "Inga nya värdar på nätet just nu."));
    return;
  }
  for (const c of cands) {
    const input = el("input", { inputmode: "numeric", autocomplete: "off", placeholder: "kod med sex siffror", "aria-label": "Kod för " + c.hostname, required: true });
    const err = el("div", { class: "err", role: "alert" });
    const form = el("form", { class: "inline", onsubmit: async (ev) => {
      ev.preventDefault();
      err.textContent = "";
      const btn = form.querySelector("button");
      btn.disabled = true;
      try {
        const r = await fetch("api/datorer/vardar", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ addr: c.addr, code: input.value }) });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || r.statusText);
        candidateKey = "";
        load();
      } catch (e) {
        err.textContent = e.message;
      } finally {
        btn.disabled = false;
      }
    } }, el("strong", {}, `${c.hostname} (${c.addr.split(":")[0]})`), input, el("button", { class: "primary", type: "submit" }, "Para ihop"), err);
    root.append(form);
  }
}

// vpnText är datorns VPN-tunnel (ADR 0018): uppe utanför kontoret, nere på kontoret.
function vpnText(v) {
  if (!v || v.state === "av") return "–";
  if (v.state === "kontoret") return "på kontoret";
  if (v.state === "fel") return "fel";
  return `uppe (${v.address})`;
}

function renderClients(clients, note) {
  $("clients-note").textContent = note || (clients.length ? "" : "Inga datorer har checkat in än. De syns här några minuter efter att installationen är klar.");
  $("clients").hidden = !clients.length;
  const body = $("clients").tBodies[0];
  body.replaceChildren();
  for (const c of clients) {
    const r = c.report || {};
    const pk = r.packages || [];
    const h = r.hardening;
    const v = r.vpn;
    const errors = [...(r.errors || []), ...pk.filter((p) => p.error).map((p) => `${p.name}: ${p.error}`),
      ...(h && h.error ? [`härdning: ${h.error}`] : []), ...(v && v.error ? [`VPN: ${v.error}`] : [])];
    const stale = c.lastSeen && Date.now() - new Date(c.lastSeen) > 30 * 60000;
    body.append(el("tr", { class: c.revoked ? "disabled" : (errors.length ? "bad" : "") },
      el("td", { class: "nowrap" }, c.hostname + (c.revoked ? " (spärrad)" : "")),
      el("td", {}, ([r.os, r.osVersion].filter(Boolean).join(" ") || "–") + (r.rebootRequired ? " (väntar på omstart)" : "")),
      el("td", { class: "nowrap" + (r.agentVersion && agentVersion && r.agentVersion !== agentVersion ? " err" : ""),
        title: r.agentVersion && agentVersion && r.agentVersion !== agentVersion ? `gammal; uppdateras till ${agentVersion} vid nästa incheckning` : "" }, r.agentVersion || "–"),
      el("td", { class: stale ? "err" : "" }, when(c.lastSeen)),
      el("td", { class: "mono nowrap" }, (r.addresses || []).join(", ") || "–"),
      el("td", {}, r.socd ? "ja" : "nej"),
      el("td", { class: v && v.state === "fel" ? "err nowrap" : "nowrap" }, vpnText(v)),
      el("td", { class: h && h.error ? "err" : "" }, h ? (h.error ? "misslyckades " : "") + when(h.applied) : "–"),
      el("td", { class: r.cccp && !r.cccp.ok ? "err" : "", title: (r.cccp && r.cccp.error) || "" },
        !r.cccp ? "–" : (r.cccp.ok ? "rapport " : "misslyckades ") + when(r.cccp.lastScan)),
      el("td", {}, r.bitlocker || "–"),
      el("td", {}, secretsButton(c)),
      el("td", {}, pk.length ? `${pk.filter((p) => p.installed).length} av ${pk.length} installerade` : "–"),
      el("td", {}, errors.join("; ") || "–")));
    const extra = secretsRow(c, 13);
    if (extra) body.append(extra);
  }
}

async function load() {
  clearTimeout(timer);
  try {
    const r = await fetch("api/datorer");
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
    const v = await r.json();
    maintenanceAt = v.conductor && v.conductor.maintenance;
    agentVersion = v.conductor && v.conductor.version !== "dev" ? v.conductor.version : "";
    if (v.conductor) renderConductor(v.conductor);
    renderHosts(v.hosts);
    renderCandidates(v.candidates);
    renderClients(v.clients, v.clientsNote);
    $("status").className = "conn";
    $("status").textContent = "Uppdaterad " + new Date().toLocaleTimeString("sv-SE");
  } catch (e) {
    $("status").className = "conn down";
    $("status").textContent = "Kunde inte hämta läget: " + e.message;
  }
  timer = setTimeout(load, 10000);
}

load();
