"use strict";
const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v; else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

function fact(name, value) {
  return [el("dt", {}, name), el("dd", {}, value || "–")];
}

function when(t) {
  return t ? new Date(t).toLocaleString("sv-SE", { dateStyle: "short", timeStyle: "short" }) : "";
}

function ago(t) {
  if (!t) return "";
  const h = (Date.now() - new Date(t).getTime()) / 3600000;
  if (h < 1) return "nyss";
  if (h < 48) return Math.floor(h) + " h sedan";
  return Math.floor(h / 24) + " dagar sedan";
}

function bytes(n) {
  if (!n) return n === 0 ? "0 B" : "";
  const u = ["B", "kB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return n.toLocaleString("sv-SE", { maximumFractionDigits: i ? 1 : 0 }) + " " + u[i];
}

function result(r, never) {
  if (!r || !r.time) return [never];
  return [(r.ok ? "Lyckades " : "Misslyckades ") + when(r.time) + (r.error ? ": " + r.error : "")];
}

let timer = null;

async function load() {
  clearTimeout(timer);
  let s;
  try {
    const r = await fetch("api/backup");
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
  $("status").textContent = s.enabled
    ? "Backup varje natt" + (s.schedule ? " kl. " + s.schedule : "") + "."
    : "Backupen är inte driftsatt än. Den kommer med i planen.";

  if (!schedDirty) $("sched").value = s.schedule || "01:00";

  const d = s.disk || {};
  const notice = [];
  if (s.enabled && !d.label) {
    notice.push(el("label", {}, "Ingen backupdisk sitter i"),
      el("p", { class: "help" }, "Nattens backup misslyckas tills en backupdisk (EC-BACKUP-1, EC-BACKUP-2 …) sitter i backupvärden."));
  } else if (s.diskOverdue) {
    notice.push(el("label", {}, "Byt backupdisk nu"),
      el("p", { class: "help" }, d.label + " har suttit i sedan " + when(d.inserted) + ". Ingen aktuell backup finns utanför huset, och socd har larmat. Ta ur disken, ta med den hem och sätt i den andra."));
  } else if (s.swapDue) {
    notice.push(el("label", {}, "Dags att byta backupdisk"),
      el("p", { class: "help" }, d.label + " har suttit i en vecka. Ta ur den, förvara den utanför huset och sätt i den andra disken."));
  }
  $("notice").hidden = notice.length === 0;
  $("notice").replaceChildren(...notice);

  $("disk").replaceChildren(
    ...fact("Sitter i", d.label || "Ingen disk"),
    ...fact("Isatt", d.inserted ? when(d.inserted) + " (" + ago(d.inserted) + ")" : ""),
    ...fact("Förra disken togs ur", when(d.removed)),
    ...fact("Backupens storlek", bytes(d.size)),
    ...fact("Ledigt på disken", bytes(d.free)));

  const rows = (s.workloads || []).map((w) => {
    let state = "OK", cls = "";
    if (w.overdue) {
      state = w.lastOk ? "Ingen lyckad backup på " + ago(w.lastOk).replace(" sedan", "") : "Ingen lyckad backup än";
      cls = "bad";
    }
    if (w.lastError && (!w.lastOk || new Date(w.lastFailure) > new Date(w.lastOk))) {
      state = "Misslyckades " + when(w.lastFailure) + ": " + w.lastError;
      cls = "bad";
    }
    if (w.unusual) {
      state = "Ovanligt många ändrade filer";
      cls = "bad";
    }
    return el("tr", { class: cls },
      el("td", {}, w.host), el("td", {}, w.workload),
      el("td", {}, w.lastOk ? when(w.lastOk) : "–"),
      el("td", {}, w.lastOk ? String(w.lastFiles) : ""),
      el("td", {}, w.lastOk ? bytes(w.lastBytes) : ""),
      el("td", {}, state));
  });
  if (!rows.length) rows.push(el("tr", {}, el("td", { colspan: "6", class: "help" }, "Inga backuper än.")));
  $("workloads").tBodies[0].replaceChildren(...rows);

  $("cloud").replaceChildren(...(s.cloud
    ? [...fact("Hink", s.cloud.bucket), ...fact("Senaste kopia", ...result(s.cloud.last, "Ingen kopia än"))]
    : fact("Läge", "Inte vald. Molnkopia till en S3-hink med Object Lock är ett tillval i planen.")));

  $("restore").replaceChildren(...fact("Senaste prov", ...result(s.restoreTest, "Inget prov än")));
  timer = setTimeout(load, 30000);
}

async function loadDisks() {
  const box = $("newdisk");
  let r;
  try {
    const res = await fetch("api/backup/diskar");
    r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
  } catch (e) {
    box.replaceChildren(el("p", { class: "help" }, "Kunde inte läsa diskarna i backupvärden: " + e.message));
    return;
  }
  if (!r.lager) {
    box.replaceChildren(el("p", { class: "help" }, "Backuplagret är inte driftsatt än. Kör planen klart först."));
    return;
  }
  const free = (r.disks || []).filter((d) => !d.mounted || d.backup);
  if (!free.length) {
    box.replaceChildren(el("p", { class: "help" }, "Ingen USB-disk som kan förberedas sitter i " + r.host + "."),
      button("Sök igen", loadDisks));
    return;
  }
  const rows = free.map((d) => {
    const desc = d.device + " – " + (d.model || "USB-disk") + ", " + bytes(d.size) + (d.label ? " (" + d.label + ")" : "");
    const check = el("input", { type: "checkbox", id: "ok-" + d.device });
    const go = button("Radera och gör till " + r.next, () => prepare(d.device, go));
    go.disabled = true;
    check.addEventListener("change", () => { go.disabled = !check.checked; });
    return el("div", { class: "row" }, el("p", {}, desc),
      el("label", {}, check, " Jag förstår att allt på " + d.device + " raderas"), go);
  });
  box.replaceChildren(...rows, button("Sök igen", loadDisks));
}

function button(text, fn) {
  const b = el("button", { type: "button" }, text);
  b.addEventListener("click", fn);
  return b;
}

async function prepare(device, btn) {
  btn.disabled = true;
  $("newdisk-msg").textContent = "Förbereder " + device + " …";
  try {
    const res = await fetch("api/backup/diskar", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device, confirm: device }) });
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
    $("newdisk-msg").textContent = device + " är nu " + r.label + ". Märk disken med etiketten så att den går att känna igen.";
  } catch (e) {
    $("newdisk-msg").textContent = "Det gick inte: " + e.message;
  }
  loadDisks();
  load();
}

let schedDirty = false;
$("sched").addEventListener("input", () => { schedDirty = true; $("sched-msg").textContent = ""; });
$("sched-save").addEventListener("click", async () => {
  $("sched-save").disabled = true;
  try {
    const res = await fetch("api/backup/klockslag", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ time: $("sched").value }) });
    const b = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(b.error || res.statusText);
    schedDirty = false;
    $("sched-msg").textContent = "Sparat. Nästa backup startar kl. " + b.time + ".";
    load();
  } catch (e) {
    $("sched-msg").textContent = "Det gick inte: " + e.message;
  }
  $("sched-save").disabled = false;
});

$("now").addEventListener("click", async () => {
  $("now").disabled = true;
  try {
    const res = await fetch("api/backup/nu", { method: "POST" });
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
    $("now-msg").textContent = "Backupen är startad. Resultatet syns i tabellen när varje arbetslast är klar.";
  } catch (e) {
    $("now-msg").textContent = "Det gick inte: " + e.message;
  }
  $("now").disabled = false;
});

let snaps = [];

function fillSnapshots() {
  const w = $("r-workload").value;
  $("r-snapshot").replaceChildren(...snaps.filter((s) => s.host + "/" + s.workload === w)
    .map((s) => el("option", { value: s.id }, when(s.time) + " (" + s.id.slice(0, 8) + ")")));
  $("r-path-row").hidden = !w.endsWith("/filserver");
}

$("snap-load").addEventListener("click", async () => {
  $("restore-msg").textContent = "Läser backupdisken …";
  try {
    const res = await fetch("api/backup/ogonblicksbilder");
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
    snaps = r.filter((s) => s.host !== "dirigent");
  } catch (e) {
    $("restore-msg").textContent = "Det gick inte: " + e.message;
    return;
  }
  const keys = [...new Set(snaps.map((s) => s.host + "/" + s.workload))].sort();
  if (!keys.length) {
    $("restore-msg").textContent = "Det finns inga backuper på disken som sitter i.";
    return;
  }
  $("r-workload").replaceChildren(...keys.map((k) => el("option", { value: k }, k.replace("/", ": "))));
  fillSnapshots();
  $("restore-form").hidden = false;
  $("restore-msg").textContent = "";
});
$("r-workload").addEventListener("change", fillSnapshots);
$("r-ok").addEventListener("change", () => { $("r-go").disabled = !$("r-ok").checked; });
$("r-go").addEventListener("click", async () => {
  const [host, workload] = $("r-workload").value.split("/");
  let path = $("r-path-row").hidden ? "" : $("r-path").value.trim().replace(/^[\\/]+/, "");
  if (path) path = "utdelningar/" + path;
  $("r-go").disabled = true;
  $("r-ok").checked = false;
  $("restore-msg").textContent = "Återställer " + workload + " …";
  try {
    const res = await fetch("api/backup/aterstall", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host, workload, snapshot: $("r-snapshot").value, path }) });
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
    $("restore-msg").textContent = path
      ? "Klart. Mappen finns nu som " + r.target.replace(/^.*\/utdelningar\//, "") + " på filservern."
      : "Klart. " + workload + " kör igen med datan från backupen." + (r.previous ? " Den tidigare datan ligger kvar i " + r.previous + " på " + host + "." : "");
  } catch (e) {
    $("restore-msg").textContent = "Det gick inte: " + e.message;
  }
});

load();
loadDisks();
