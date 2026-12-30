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
  return t ? new Date(t).toLocaleString("en-GB", { dateStyle: "short", timeStyle: "short" }) : "";
}

function ago(t) {
  if (!t) return "";
  const h = (Date.now() - new Date(t).getTime()) / 3600000;
  if (h < 1) return "just now";
  if (h < 48) return Math.floor(h) + " h ago";
  return Math.floor(h / 24) + " days ago";
}

function bytes(n) {
  if (!n) return n === 0 ? "0 B" : "";
  const u = ["B", "kB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return n.toLocaleString("en-GB", { maximumFractionDigits: i ? 1 : 0 }) + " " + u[i];
}

function result(r, never) {
  if (!r || !r.time) return [never];
  return [(r.ok ? "Succeeded " : "Failed ") + when(r.time) + (r.error ? ": " + r.error : "")];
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
    $("status").textContent = "Could not get the status: " + e.message;
    $("status").className = "conn down";
    timer = setTimeout(load, 5000);
    return;
  }
  $("status").className = "conn";
  $("main").hidden = false;
  $("status").textContent = s.enabled
    ? "Backup every night" + (s.schedule ? " at " + s.schedule : "") + "."
    : "The backup is not deployed yet. It comes with the plan.";

  if (!schedDirty) $("sched").value = s.schedule || "01:00";

  const d = s.disk || {};
  const notice = [];
  if (s.enabled && !d.label) {
    notice.push(el("label", {}, "No backup disk is plugged in"),
      el("p", { class: "help" }, "The nightly backup fails until a backup disk (EC-BACKUP-1, EC-BACKUP-2 …) is plugged into the backup host."));
  } else if (s.diskOverdue) {
    notice.push(el("label", {}, "Swap the backup disk now"),
      el("p", { class: "help" }, d.label + " has been plugged in since " + when(d.inserted) + ". There is no recent backup off site, and socd has raised an alert. Unplug the disk, take it home and plug in the other one."));
  } else if (s.swapDue) {
    notice.push(el("label", {}, "Time to swap the backup disk"),
      el("p", { class: "help" }, d.label + " has been plugged in for a week. Unplug it, keep it off site and plug in the other disk."));
  }
  $("notice").hidden = notice.length === 0;
  $("notice").replaceChildren(...notice);

  $("disk").replaceChildren(
    ...fact("Plugged in", d.label || "No disk"),
    ...fact("Inserted", d.inserted ? when(d.inserted) + " (" + ago(d.inserted) + ")" : ""),
    ...fact("Previous disk removed", when(d.removed)),
    ...fact("Backup size", bytes(d.size)),
    ...fact("Free on the disk", bytes(d.free)));

  const rows = (s.workloads || []).map((w) => {
    let state = "OK", cls = "";
    if (w.overdue) {
      state = w.lastOk ? "No successful backup for " + ago(w.lastOk).replace(" ago", "") : "No successful backup yet";
      cls = "bad";
    }
    if (w.lastError && (!w.lastOk || new Date(w.lastFailure) > new Date(w.lastOk))) {
      state = "Failed " + when(w.lastFailure) + ": " + w.lastError;
      cls = "bad";
    }
    if (w.unusual) {
      state = "Unusually many changed files";
      cls = "bad";
    }
    return el("tr", { class: cls },
      el("td", {}, w.host), el("td", {}, w.workload),
      el("td", {}, w.lastOk ? when(w.lastOk) : "–"),
      el("td", {}, w.lastOk ? String(w.lastFiles) : ""),
      el("td", {}, w.lastOk ? bytes(w.lastBytes) : ""),
      el("td", {}, state));
  });
  if (!rows.length) rows.push(el("tr", {}, el("td", { colspan: "6", class: "help" }, "No backups yet.")));
  $("workloads").tBodies[0].replaceChildren(...rows);

  $("cloud").replaceChildren(...(s.cloud
    ? [...fact("Bucket", s.cloud.bucket), ...fact("Latest copy", ...result(s.cloud.last, "No copy yet"))]
    : fact("State", "Not chosen. A cloud copy to an S3 bucket with Object Lock is an option in the plan.")));

  $("restore").replaceChildren(...fact("Latest test", ...result(s.restoreTest, "No test yet")));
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
    box.replaceChildren(el("p", { class: "help" }, "Could not read the disks in the backup host: " + e.message));
    return;
  }
  if (!r.lager) {
    box.replaceChildren(el("p", { class: "help" }, "The backup store is not deployed yet. Finish the plan first."));
    return;
  }
  const free = (r.disks || []).filter((d) => !d.mounted || d.backup);
  if (!free.length) {
    box.replaceChildren(el("p", { class: "help" }, "No USB disk that can be prepared is plugged into " + r.host + "."),
      button("Look again", loadDisks));
    return;
  }
  const rows = free.map((d) => {
    const desc = d.device + " – " + (d.model || "USB disk") + ", " + bytes(d.size) + (d.label ? " (" + d.label + ")" : "");
    const check = el("input", { type: "checkbox", id: "ok-" + d.device });
    const go = button("Erase and make it " + r.next, () => prepare(d.device, go));
    go.disabled = true;
    check.addEventListener("change", () => { go.disabled = !check.checked; });
    return el("div", { class: "row" }, el("p", {}, desc),
      el("label", {}, check, " I understand that everything on " + d.device + " is erased"), go);
  });
  box.replaceChildren(...rows, button("Look again", loadDisks));
}

function button(text, fn) {
  const b = el("button", { type: "button" }, text);
  b.addEventListener("click", fn);
  return b;
}

async function prepare(device, btn) {
  btn.disabled = true;
  $("newdisk-msg").textContent = "Preparing " + device + " …";
  try {
    const res = await fetch("api/backup/diskar", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device, confirm: device }) });
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
    $("newdisk-msg").textContent = device + " is now " + r.label + ". Mark the disk with the label so that it can be recognised.";
  } catch (e) {
    $("newdisk-msg").textContent = "It did not work: " + e.message;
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
    $("sched-msg").textContent = "Saved. The next backup starts at " + b.time + ".";
    load();
  } catch (e) {
    $("sched-msg").textContent = "It did not work: " + e.message;
  }
  $("sched-save").disabled = false;
});

$("now").addEventListener("click", async () => {
  $("now").disabled = true;
  try {
    const res = await fetch("api/backup/nu", { method: "POST" });
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
    $("now-msg").textContent = "The backup has started. The result shows in the table when each workload is done.";
  } catch (e) {
    $("now-msg").textContent = "It did not work: " + e.message;
  }
  $("now").disabled = false;
});

let snaps = [];

function fillSnapshots() {
  const w = $("r-workload").value;
  $("r-snapshot").replaceChildren(...snaps.filter((s) => s.host + "/" + s.workload === w)
    .map((s) => el("option", { value: s.id }, when(s.time) + " (" + s.id.slice(0, 8) + ")")));
  $("r-path-row").hidden = !w.endsWith("/fileserver");
}

$("snap-load").addEventListener("click", async () => {
  $("restore-msg").textContent = "Reading the backup disk …";
  try {
    const res = await fetch("api/backup/ogonblicksbilder");
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
    snaps = r.filter((s) => s.host !== "dirigent");
  } catch (e) {
    $("restore-msg").textContent = "It did not work: " + e.message;
    return;
  }
  const keys = [...new Set(snaps.map((s) => s.host + "/" + s.workload))].sort();
  if (!keys.length) {
    $("restore-msg").textContent = "There are no backups on the disk that is plugged in.";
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
  $("restore-msg").textContent = "Restoring " + workload + " …";
  try {
    const res = await fetch("api/backup/aterstall", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host, workload, snapshot: $("r-snapshot").value, path }) });
    const r = await res.json();
    if (!res.ok) throw new Error(r.error || res.statusText);
    $("restore-msg").textContent = path
      ? "Done. The folder is now at " + r.target.replace(/^.*\/utdelningar\//, "") + " on the file server."
      : "Done. " + workload + " is running again with the data from the backup." + (r.previous ? " The previous data is kept in " + r.previous + " on " + host + "." : "");
  } catch (e) {
    $("restore-msg").textContent = "It did not work: " + e.message;
  }
});

load();
loadDisks();
