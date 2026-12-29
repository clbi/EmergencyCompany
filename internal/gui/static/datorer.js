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
  if (!t || t.startsWith("0001")) return "never";
  const d = new Date(t);
  const min = Math.round((Date.now() - d) / 60000);
  if (min < 1) return "just now";
  if (min < 60) return min + " min ago";
  return d.toLocaleString("en-GB", { dateStyle: "short", timeStyle: "short" });
}

// Open logs and half-typed codes must not disappear when the page refreshes.
const openLogs = new Set();
let candidateKey = "";
let timer = null;
// Shown secrets (administrator passwords, BitLocker keys) per computer.
const shownSecrets = new Map();

// secretsButton shows or hides the computer's secrets on a row of its own.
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
      shownSecrets.set(c.id, [{ kind: "", name: "Could not get them", secret: e.message }]);
    }
    load();
  } }, shown ? "Hide" : "Show");
}

function secretsRow(c, cols) {
  const list = shownSecrets.get(c.id);
  if (!list) return null;
  const label = (x) => x.kind === "bitlocker" ? `BitLocker key (${x.name})` : x.kind === "admin" ? `Password for ${x.name}` : x.name;
  return el("tr", {}, el("td", { colspan: cols },
    ...(list.length ? list : [{ name: "No saved secrets yet", secret: "" }]).map((x) =>
      el("div", {}, label(x) + (x.secret ? ": " : ""), el("span", { class: "mono" }, x.secret),
        x.updated ? el("span", { class: "help" }, " (" + when(x.updated) + ")") : null))));
}

async function showLog(host, name, box) {
  return fetchLog(`api/datorer/vardar/${encodeURIComponent(host)}/tjanster/${encodeURIComponent(name)}/logg?rader=200`, box);
}

async function fetchLog(url, box) {
  box.textContent = "getting the log…";
  try {
    const r = await fetch(url);
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    box.textContent = j.text.trim() || "(the log is empty)";
    box.scrollTop = box.scrollHeight;
  } catch (e) {
    box.textContent = "Could not get the log: " + e.message;
  }
}

function workloadRow(h, w) {
  const key = h.name + "/" + w.name;
  const box = el("pre", { class: "log" });
  const logRow = el("tr", {}, el("td", { colspan: 4 }, box));
  logRow.hidden = !openLogs.has(key);
  const btn = el("button", { type: "button", onclick: () => {
    if (openLogs.has(key)) { openLogs.delete(key); logRow.hidden = true; btn.textContent = "Show log"; return; }
    openLogs.add(key); logRow.hidden = false; btn.textContent = "Hide log"; showLog(h.name, w.name, box);
  } }, openLogs.has(key) ? "Hide log" : "Show log");
  if (openLogs.has(key)) showLog(h.name, w.name, box);
  const state = w.state === "running" ? "running" : (w.detail || w.state);
  const bad = w.state !== "running" || w.restarts > 0;
  const row = el("tr", { class: bad ? "bad" : "" },
    el("td", {}, w.name), el("td", {}, w.kind === "vm" ? "VM" : "container"),
    el("td", {}, el("span", { class: w.state === "running" ? "live on" : "live off" }, state + (w.restarts ? `, restarted ${w.restarts} time(s)` : ""))),
    el("td", { class: "actions" }, w.kind === "vm" ? null : btn));
  return [row, logRow];
}

// Security updates on the conductor and hosts (ADR 0021).
function updatesFacts(u, maintenance, ask) {
  if (!u) return [];
  if (!u.apt) return [el("dt", {}, "Updates"), el("dd", { class: "err" }, "installed from an older USB stick without apt; reinstall to get security updates")];
  // A new machine counts from when it was installed (ADR 0039).
  const since = u.lastUpgrade || u.installed;
  const old = !since || Date.now() - new Date(since) > 72 * 3600000;
  const out = [el("dt", {}, "Updates"), el("dd", { class: old ? "err" : "" }, "security updates " + (u.lastUpgrade ? when(u.lastUpgrade) : "not installed yet") + (old ? " (too old, see the Updates page)" : ""))];
  if (u.pendingWorkloads && u.pendingWorkloads.length) {
    const at = maintenance ? new Date(maintenance).toLocaleString("en-GB", { weekday: "long", day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" }) : "in the maintenance window";
    out.push(el("dt", {}, "New version"), el("dd", {}, `${u.pendingWorkloads.join(", ")} ${ask ? "wait for your approval on the Updates page" : "restart " + at}`));
  }
  if (u.kernel) {
    // The kernel from the release (issue #146). If it did not boot, systemd-boot
    // went back to the previous one.
    const failed = u.kernelInstalled && u.kernelInstalled !== u.kernel && !u.rebootRequired;
    out.push(el("dt", {}, "Kernel"), el("dd", { class: failed ? "err" : "" },
      u.kernel + (failed ? ` (${u.kernelInstalled} did not boot, the machine went back to the previous kernel)` : "") +
      (u.rebootRequired && u.kernelInstalled && u.kernelInstalled !== u.kernel ? `, ${u.kernelInstalled} boots at the restart` : "")));
  }
  if (u.rebootRequired) {
    const at = maintenance ? new Date(maintenance).toLocaleString("en-GB", { weekday: "long", day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" }) : "in the maintenance window";
    out.push(el("dt", {}, "Restart"), el("dd", {}, `pending, done ${at}` + (u.rebootPackages && u.rebootPackages.length ? ` (${u.rebootPackages.join(", ")})` : "")));
  }
  return out;
}

function renderConductor(c) {
  const at = c.maintenance ? new Date(c.maintenance).toLocaleString("en-GB", { weekday: "long", day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" }) : "in the maintenance window";
  let release = c.releaseError ? `cannot download: ${c.releaseError}` : (c.checked ? `last checked ${when(c.checked)}` : "not checked yet");
  if (c.available) release = `${c.available} is downloaded and ${c.ask ? "waits for your approval on the Updates page" : "is installed " + at}` + (c.availableKernel ? `, with the kernel ${c.availableKernel}` : "");
  // The log box survives the page's refreshes, so an open log stays open.
  if (!conductorLog) {
    conductorLog = el("pre", { class: "log" });
    conductorLog.hidden = true;
    const btn = el("button", { type: "button", onclick: () => {
      conductorLog.hidden = !conductorLog.hidden;
      btn.textContent = conductorLog.hidden ? "Show the conductor's log" : "Hide the conductor's log";
      if (!conductorLog.hidden) fetchLog("api/datorer/dirigent/logg?rader=300", conductorLog);
    } }, "Show the conductor's log");
    conductorLogButton = el("p", {}, btn);
  }
  $("conductor").replaceChildren(el("dl", { class: "facts" },
    el("dt", {}, "Version"), el("dd", {}, c.version || "–"),
    el("dt", {}, "New version"), el("dd", { class: c.releaseError && !c.available ? "err" : "" }, release),
    ...updatesFacts(c.updates, c.maintenance, c.ask)), conductorLogButton, conductorLog);
}

let conductorLog = null;
let conductorLogButton = null;

// usageFact is a row with a bar for how much of the CPU or memory is in use.
function usageFact(name, percent, text) {
  const p = Math.min(100, Math.max(0, Math.round(percent)));
  const bar = el("div", { class: "bar" + (p >= 90 ? " high" : ""), role: "meter", "aria-label": name,
    "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": p, "aria-valuetext": text }, el("div"));
  bar.firstChild.style.width = p + "%";
  return [el("dt", {}, name), el("dd", { class: "usage" }, bar, el("span", {}, text))];
}

// usageFacts shows the host's load. Hosts with an older host agent do not send it.
function usageFacts(info) {
  const u = info.usage;
  if (!u || !info.memoryMB) return [];
  const gb = (mb) => (mb / 1024).toLocaleString("en-GB", { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const mem = 100 * u.memoryUsedMB / info.memoryMB;
  return [...usageFact("CPU", u.cpuPercent, `${Math.round(u.cpuPercent)} %`),
    ...usageFact("Memory", mem, `${Math.round(mem)} % (${gb(u.memoryUsedMB)} of ${gb(info.memoryMB)} GB)`)];
}

let maintenanceAt = null;
// updatesAsk is that new versions wait for an approval (ADR 0033).
let updatesAsk = false;
// agentVersion is the conductor's version; the client agents are updated to it.
let agentVersion = "";

function renderHosts(hosts) {
  const root = $("hosts");
  root.replaceChildren();
  if (!hosts.length) {
    root.append(el("p", {}, "No host is paired yet. The first one is paired in the plan step Pair host."));
    return;
  }
  for (const h of hosts) {
    const facts = el("dl", { class: "facts" },
      el("dt", {}, "Address"), el("dd", { class: "mono" }, h.addr),
      el("dt", {}, "Role"), el("dd", {}, h.router ? "router, runs the plan's services" : "extra host"),
      el("dt", {}, "Status"), el("dd", { class: h.online ? "" : "err" }, el("span", { class: h.online ? "live on" : "live off" }, h.online ? "responding" : (h.error || "not responding"))));
    if (h.info) {
      facts.append(el("dt", {}, "Machine"), el("dd", {}, `${h.info.cpus} CPU, ${Math.round(h.info.memoryMB / 1024)} GB memory, can run ${(h.info.kinds || []).map((k) => k === "vm" ? "VMs" : "containers").join(" and ")}`));
      facts.append(...usageFacts(h.info));
      facts.append(el("dt", {}, "Version"), el("dd", {}, h.info.version || "–"));
      facts.append(...updatesFacts(h.info.updates, maintenanceAt, updatesAsk));
    }
    if (h.online && h.error) facts.append(el("dt", {}, "Error"), el("dd", { class: "err" }, h.error));
    if (h.note) facts.append(el("dt", {}, "Latest"), el("dd", {}, h.note));
    facts.append(el("dt", {}, "Paired"), el("dd", {}, when(h.paired)));
    const table = el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "Service"), el("th", {}, "Type"), el("th", {}, "State"), el("th", {}))));
    const body = el("tbody");
    for (const w of h.workloads) body.append(...workloadRow(h, w));
    table.append(body);
    root.append(el("h3", {}, h.name), facts, h.workloads.length ? table : el("p", { class: "help" }, h.online ? "No services on the host yet." : null));
  }
}

function renderCandidates(cands) {
  const key = cands.map((c) => c.addr).join(",");
  // Do not redraw while the technician types a code.
  if (key === candidateKey) return;
  candidateKey = key;
  const root = $("candidates");
  root.replaceChildren();
  if (!cands.length) {
    root.append(el("p", {}, "No new hosts on the network right now."));
    return;
  }
  for (const c of cands) {
    const input = el("input", { inputmode: "numeric", autocomplete: "off", placeholder: "six-digit code", "aria-label": "Code for " + c.hostname, required: true });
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
    } }, el("strong", {}, `${c.hostname} (${c.addr.split(":")[0]})`), input, el("button", { class: "primary", type: "submit" }, "Pair"), err);
    root.append(form);
  }
}

// vpnText is the computer tunnel (ADR 0018): up outside the office, down at the office.
function vpnText(v) {
  if (!v || v.state === "av") return "–";
  if (v.state === "kontoret") return "at the office";
  if (v.state === "fel") return "error";
  return `up (${v.address})`;
}

function renderClients(clients, note) {
  $("clients-note").textContent = note || (clients.length ? "" : "No computers have checked in yet. They show up here a few minutes after the installation is finished.");
  $("clients").hidden = !clients.length;
  const body = $("clients").tBodies[0];
  body.replaceChildren();
  for (const c of clients) {
    const r = c.report || {};
    const pk = [...(r.packages || []), ...(r.apps || []).map((a) => ({ name: a.id, installed: a.installed, error: a.error }))];
    const h = r.hardening;
    const v = r.vpn;
    const errors = [...(r.errors || []), ...pk.filter((p) => p.error).map((p) => `${p.name}: ${p.error}`),
      ...(h && h.error ? [`hardening: ${h.error}`] : []), ...(v && v.error ? [`VPN: ${v.error}`] : [])];
    const stale = c.lastSeen && Date.now() - new Date(c.lastSeen) > 30 * 60000;
    body.append(el("tr", { class: c.revoked ? "disabled" : (errors.length ? "bad" : "") },
      el("td", { class: "nowrap" }, c.hostname + (c.revoked ? " (revoked)" : "")),
      el("td", {}, ([r.os, r.osVersion].filter(Boolean).join(" ") || "–") + (r.rebootRequired ? " (waiting for restart)" : "")),
      el("td", { class: "nowrap" + (r.agentVersion && agentVersion && r.agentVersion !== agentVersion ? " err" : ""),
        title: r.agentVersion && agentVersion && r.agentVersion !== agentVersion ? `old; updated to ${agentVersion} at the next check-in` : "" }, r.agentVersion || "–"),
      el("td", { class: stale ? "err" : "" }, when(c.lastSeen)),
      el("td", { class: "mono nowrap" }, (r.addresses || []).join(", ") || "–"),
      el("td", {}, r.socd ? "yes" : "no"),
      el("td", { class: v && v.state === "fel" ? "err nowrap" : "nowrap" }, vpnText(v)),
      el("td", { class: h && h.error ? "err" : "" }, h ? (h.error ? "failed " : "") + when(h.applied) : "–"),
      el("td", { class: r.cccp && !r.cccp.ok ? "err" : "", title: (r.cccp && r.cccp.error) || "" },
        !r.cccp ? "–" : (r.cccp.ok ? "report " : "failed ") + when(r.cccp.lastScan)),
      el("td", {}, r.bitlocker || "–"),
      el("td", {}, secretsButton(c)),
      el("td", {}, pk.length ? `${pk.filter((p) => p.installed).length} of ${pk.length} installed` : "–"),
      el("td", {}, errors.join("; ") || "–")));
    const extra = secretsRow(c, 13);
    if (extra) body.append(extra);
  }
}

// The programs for the Windows (ADR 0030) and Ubuntu computers (ADR 0050), and
// the settings for a USB stick. They are fetched once, so that the refresh does
// not undo choices that are not saved. prefix is for the ids on the page, and
// apps the name of the list in the API.
const programForms = [
  { prefix: "", catalog: "catalog", apps: "apps" },
  { prefix: "ubuntu-", catalog: "ubuntuCatalog", apps: "ubuntuApps" },
];

function renderPrograms(f, v) {
  const catalog = v[f.catalog], apps = v[f.apps];
  const chosen = new Set(apps), known = new Set(catalog.map((a) => a.id));
  const byCategory = new Map();
  for (const a of catalog) byCategory.set(a.category, [...(byCategory.get(a.category) || []), a]);
  $(f.prefix + "catalog").replaceChildren(...[...byCategory].map(([name, list]) => el("fieldset", {}, el("legend", {}, name),
    ...list.map((a) => el("label", { class: "check", title: a.id },
      el("input", { type: "checkbox", value: a.id, checked: chosen.has(a.id) ? "" : null }), a.name)))));
  $(f.prefix + "other-apps").value = apps.filter((id) => !known.has(id)).join(", ");
  for (const e of $(f.prefix + "programs").elements) e.disabled = !!v.note;
  $(f.prefix + "programs-status").textContent = v.note || "";
}

async function loadPrograms() {
  try {
    const r = await fetch("api/datorer/program");
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    for (const f of programForms) renderPrograms(f, j);
    $("usb-download").disabled = !j.usb;
    $("usb-error").textContent = j.usb ? "" : "Available when the plan has set up client management and Samba AD.";
  } catch (e) {
    for (const f of programForms) $(f.prefix + "programs-error").textContent = "Could not get the programs: " + e.message;
  }
}

for (const f of programForms) {
  const form = $(f.prefix + "programs"), status = $(f.prefix + "programs-status"), error = $(f.prefix + "programs-error");
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const button = form.querySelector("button");
    error.textContent = status.textContent = "";
    const apps = [...$(f.prefix + "catalog").querySelectorAll("input:checked")].map((i) => i.value)
      .concat($(f.prefix + "other-apps").value.split(/[\s,;]+/).filter(Boolean));
    button.disabled = true;
    try {
      const r = await fetch("api/datorer/program", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ [f.apps]: apps }) });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
      status.textContent = "Saved. The computers get the change when the plan has updated client management.";
    } catch (e) {
      error.textContent = e.message;
    } finally {
      button.disabled = false;
    }
  });
}

$("usb-download").addEventListener("click", async () => {
  $("usb-error").textContent = "";
  try {
    const r = await fetch("api/datorer/usb" + ($("usb-wipe").checked ? "?wipe=1" : ""), { method: "POST" });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
    const url = URL.createObjectURL(await r.blob());
    el("a", { href: url, download: "emergencycompany.json" }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e) {
    $("usb-error").textContent = e.message;
  }
});

async function load() {
  clearTimeout(timer);
  try {
    const r = await fetch("api/datorer");
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
    const v = await r.json();
    maintenanceAt = v.conductor && v.conductor.maintenance;
    updatesAsk = !!(v.conductor && v.conductor.ask);
    agentVersion = v.conductor && v.conductor.version !== "dev" ? v.conductor.version : "";
    if (v.conductor) renderConductor(v.conductor);
    renderHosts(v.hosts);
    renderCandidates(v.candidates);
    renderClients(v.clients, v.clientsNote);
    $("status").className = "conn";
    $("status").textContent = "Updated " + new Date().toLocaleTimeString("en-GB");
  } catch (e) {
    $("status").className = "conn down";
    $("status").textContent = "Could not get the status: " + e.message;
  }
  timer = setTimeout(load, 10000);
}

load();
loadPrograms();
