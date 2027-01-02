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

async function call(method, url, body) {
  const r = await fetch(url, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body && JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j.error || r.statusText), { status: r.status });
  return j;
}

const when = (t) => new Date(t).toLocaleString("en-GB", { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

// security says when a machine last installed its security updates.
function security(s) {
  if (!s) return el("td", {}, "–");
  if (!s.apt) return el("td", { class: "err" }, "no apt; reinstall from a new USB stick");
  const since = s.lastUpgrade || s.installed;
  const old = !since || Date.now() - new Date(since) > 72 * 3600000;
  const text = s.upgrading ? "installing now…" : s.lastUpgrade ? when(s.lastUpgrade) : "not yet";
  return el("td", {}, el("span", { class: old && !s.upgrading ? "err" : "" }, text),
    s.upgradeError && !s.upgrading ? el("div", { class: "err lines" }, "Failed: " + s.upgradeError) : null);
}

// The form is filled in once, so that a refresh does not undo what is being changed.
let scheduleShown = false;
function renderSchedule(v) {
  if (!scheduleShown) {
    scheduleShown = true;
    $("every").value = v.schedule.every;
    $("day").value = v.schedule.day;
    $("at").value = v.schedule.at;
  }
  $("day-label").hidden = $("every").value !== "week";
  $("next-look").textContent = new Date(v.nextLook) > new Date() ? `Next time: ${when(v.nextLook)}.` : "Next time: within a quarter of an hour.";
}

// Fills in the restart form once, for the same reason.
let restartsShown = false;
function restartDay() {
  $("restart-day-label").hidden = $("restart-every").value === "day";
  $("restart-on").textContent = $("restart-every").value === "month" ? "on the first" : "on";
}
function renderRestarts(v) {
  if (!restartsShown) {
    restartsShown = true;
    $("restart-every").value = v.restarts.every;
    $("restart-day").value = v.restarts.day;
    $("restart-at").value = v.restarts.at;
    restartDay();
  }
  $("next-restart").textContent = `Next time: ${when(v.maintenance)}.`;
}

const results = { looking: ["", "checking…"], current: ["ok", "Up to date"], new: ["warning", "New version, waits to be installed"], failed: ["failed", "Failed"] };

function renderComponents(v) {
  const cs = v.components;
  $("components-card").hidden = !cs.length;
  const n = (s) => cs.filter((c) => c.state === s).length;
  const counts = [[n("current"), "up to date"], [n("new"), "with something new"], [n("failed"), "failed"]].filter(([k]) => k).map(([k, s]) => `${k} ${s}`);
  $("components-summary").textContent = v.looking ? `Checking ${cs.length} components, ${cs.length - n("looking")} done.`
    : `${cs.length} components checked ${when(v.checked)}: ${counts.join(", ")}.`;
  $("components").replaceChildren(...cs.map((c) => {
    let [state, text] = results[c.state];
    // A security update is already installed; its detail says what is left.
    if (c.state === "new" && c.detail && c.detail.startsWith("installed")) text = "Installed, the machine waits for a restart";
    else if (c.detail) text += (c.state === "failed" ? ": " : ", ") + c.detail;
    return el("tr", {}, el("td", {}, c.name, c.parts ? el("div", { class: "help" }, c.parts.join(", ")) : null),
      el("td", {}, c.host || (c.name.startsWith("Ubuntu") ? "The conductor" : "All")),
      el("td", {}, el("span", { class: "verdict lines " + state }, text)));
  }));
}

let timer = null;
let view = null;

const mb = (bytes) => Math.round((bytes || 0) / 1e6);

function verdict(v, services) {
  if (v.running) return ["busy", "Updating. The services come back one at a time."];
  if (v.fetching) return ["busy", `Downloading ${v.fetching}: ${mb(v.fetched)} of ${mb(v.fetchSize)} MB.`];
  if (v.looking) return ["busy", "Looking for new versions and installing security updates…"];
  const what = [v.available, services ? `new versions of ${services} service${services > 1 ? "s" : ""}` : ""].filter(Boolean).join(" and ");
  const reboot = v.reboot || v.hosts.some((h) => h.reboot);
  if (what || reboot) {
    const text = what ? `Ready to install: ${what}.` : "No new versions, but a machine waits for a restart after security updates.";
    const waits = what && v.ask && !v.approved;
    return [waits ? "warning" : "ok", text + (waits ? " Nothing is installed until you say so." : ` Done ${when(v.maintenance)}, or now if you choose to.`)];
  }
  if (v.error) return ["failed", "Could not look for new versions of the programs."];
  if (!v.checked) return ["", "Not looked for yet."];
  const failed = v.hosts.map((h) => h.security).concat(v.self).some((s) => s && s.upgradeError);
  if (failed) return ["failed", "No new versions, but security updates failed on a machine. See Machines below."];
  return ["ok", "Everything is up to date."];
}

function setBar(bar, part) {
  const percent = Math.floor(part * 100);
  bar.firstElementChild.style.width = percent + "%";
  bar.setAttribute("aria-valuenow", percent);
}

function duration(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  const min = Math.floor(s / 60);
  return min < 60 ? `${min} min ${s % 60} s` : `${Math.floor(min / 60)} h ${min % 60} min`;
}

// clock is how far this computer's clock is ahead of the conductor's, whose
// times the steps have.
let clock = 0;

const glyphs = { done: "✓", failed: "!" };

function stepRow(s, running) {
  let state = "";
  if (s.state === "running") state = duration(Date.now() - clock - new Date(s.started));
  else if (s.state === "failed") state = "failed";
  else if (s.state === "waiting") state = running ? "waiting" : "not done";
  else if (s.started) state = duration(new Date(s.finished) - new Date(s.started));
  return el("li", { class: "step " + s.state }, glyphs[s.state] ? el("span", { class: "glyph", "aria-hidden": "true" }, glyphs[s.state]) : null,
    el("div", { class: "row" }, el("span", { class: "title" }, s.text), el("span", { class: "state" }, state)),
    s.note ? el("div", { class: s.state === "failed" ? "err" : "msg" }, s.note) : null);
}

// stepGroups shows the steps under the machine they are done on.
function stepGroups(steps, running) {
  const out = [];
  let list = null;
  steps.forEach((s, i) => {
    if (!i || s.host !== steps[i - 1].host) {
      list = el("ol", { class: "steps" });
      out.push(el("h3", {}, s.host || "The conductor"), list);
    }
    list.append(stepRow(s, running));
  });
  return out;
}

// The steps are open while an update runs, and folded when it is done, unless
// something went wrong. After that the reader decides.
let shownRun = "";

function renderLast(v) {
  const r = v.last;
  $("last-card").hidden = !r;
  if (!r) return;
  const problems = r.problems || [];
  const steps = r.stages || [];
  const failed = steps.filter((s) => s.state === "failed").length;
  const over = failed + steps.filter((s) => s.state === "done").length;
  $("last-title").textContent = v.running ? "Ongoing update" : "Latest update";
  const who = r.by ? `by ${r.by}` : "in the maintenance window";
  let state = "ok", text = `Done ${when(r.finished || r.started)}, started ${who}.`;
  if (v.running) [state, text] = ["", `Started ${when(r.started)} ${who}.`];
  else if (r.error) [state, text] = ["failed", `Stopped ${when(r.finished)}: ${r.error}`];
  else if (problems.length || failed) [state, text] = ["warning", `Done ${when(r.finished)}, but not everything worked.`];
  $("last-verdict").className = "verdict " + state;
  $("last-verdict").textContent = text;

  $("last-progress").hidden = !v.running;
  $("last-count").textContent = steps.length ? `${over} of ${steps.length} steps done, ${duration(Date.now() - clock - new Date(r.started))} so far.` : "Asking the machines what they need…";
  setBar($("last-bar"), r.progress || 0);

  $("last-problems").hidden = !problems.length;
  $("last-problems").replaceChildren(...problems.map((p) => el("li", {}, p)));
  $("last-details").hidden = !steps.length;
  const run = r.started + (v.running ? " running" : "");
  if (shownRun !== run) {
    shownRun = run;
    $("last-details").open = v.running || !!r.error || failed > 0;
  }
  $("last-steps").replaceChildren(...stepGroups(steps, v.running));
}

// Between the answers, and while the conductor is away, the times go on.
setInterval(() => { if (view && view.running) renderLast(view); }, 1000);

function render(v) {
  view = v;
  clock = Date.now() - new Date(v.now);
  $("fetch-bar").hidden = !v.fetching;
  if (v.fetching) setBar($("fetch-bar"), (v.fetched || 0) / (v.fetchSize || 1));
  const services = v.hosts.reduce((n, h) => n + h.pending.length, 0);
  const [state, text] = verdict(v, services);
  $("verdict").className = "verdict " + state;
  $("verdict").textContent = text;
  const facts = [["Installed", v.version]];
  if (v.available) facts.push(["Downloaded", v.available + (v.kernel ? `, with the kernel ${v.kernel}` : "")]);
  if (v.checked) facts.push(["Last looked", when(v.checked)]);
  if (v.error) facts.push(["Problem", v.error]);
  $("facts").replaceChildren(...facts.flatMap(([k, x]) => [el("dt", {}, k), el("dd", {}, x)]));

  const busy = v.running || v.looking;
  const something = !!v.available || services > 0;
  const reboot = v.reboot || v.hosts.some((h) => h.reboot);
  $("now").hidden = busy || !(something || reboot);
  if ($("now").hidden) $("confirm").hidden = true;
  $("approve").hidden = busy || !something || !v.ask;
  $("approve").textContent = v.approved ? `Do not install ${when(v.maintenance)}` : `Install ${when(v.maintenance)}`;
  $("look").disabled = busy;

  $("changes-card").hidden = !v.available;
  $("changes").replaceChildren(...(v.changes.length ? v.changes.flatMap((c) => [el("h3", {}, c.version), el("ul", {}, ...c.changes.map((x) => el("li", {}, x)))])
    : [el("p", {}, "This version does not list what is new. See ", el("a", { href: "https://github.com/clbi/EmergencyCompany/releases", target: "_blank", rel: "noreferrer" }, "the releases on GitHub"), ".")]));

  for (const i of document.querySelectorAll("input[name=when]")) i.checked = (i.value === "ask") === v.ask;

  renderSchedule(v);
  renderRestarts(v);
  renderComponents(v);
  const self = v.self ? [el("tr", {}, el("td", {}, "The conductor"), el("td", {}, v.version), security(v.self), el("td", {}, v.self.rebootRequired ? "– (waits for a restart)" : "–"))] : [];
  $("hosts").replaceChildren(...self, ...v.hosts.map((h) => el("tr", { class: h.online ? "" : "bad" },
    el("td", {}, h.name), el("td", {}, h.online ? h.version || "–" : "does not answer"),
    security(h.security),
    el("td", {}, (h.pending.join(", ") || "–") + (h.reboot ? " (the host waits for a restart)" : ""),
      h.note ? el("div", { class: "err" }, "Could not look for new images: " + h.note) : null))));
  renderLast(v);
}

async function load() {
  clearTimeout(timer);
  let wait = 60000;
  try {
    const before = view;
    const v = await call("GET", "api/updates");
    // The conductor has a new version, and so has this page.
    if (before && before.version !== v.version) return location.reload();
    render(v);
    if (v.running || v.looking) wait = 3000;
  } catch (e) {
    // The conductor forgets the sign-ins when it restarts. The sign-in page
    // leads back here.
    if (e.status === 401) return location.reload();
    if (view && view.running) {
      $("verdict").textContent = "The conductor restarts. This page comes back by itself.";
    } else {
      $("error").textContent = e.message;
    }
    wait = 5000;
  }
  timer = setTimeout(load, wait);
}

async function act(method, url, body) {
  $("error").textContent = "";
  try {
    await call(method, url, body);
  } catch (e) {
    $("error").textContent = e.message;
  }
  await load();
}

$("look").addEventListener("click", () => act("POST", "api/updates/look"));
$("now").addEventListener("click", () => { $("confirm").hidden = false; $("confirm-now").focus(); });
$("cancel").addEventListener("click", () => { $("confirm").hidden = true; });
$("confirm-now").addEventListener("click", () => { $("confirm").hidden = true; act("POST", "api/updates/now"); });
$("approve").addEventListener("click", () => act("PUT", "api/updates/choice", { approved: !view.approved }));
$("every").addEventListener("change", () => { $("day-label").hidden = $("every").value !== "week"; });
$("schedule").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("schedule-error").textContent = "";
  try {
    await call("PUT", "api/updates/schedule", { every: $("every").value, at: $("at").value, day: Number($("day").value) });
  } catch (e) {
    $("schedule-error").textContent = e.message;
    return;
  }
  await load();
  $("next-look").textContent = "Saved. " + $("next-look").textContent;
});
$("restart-every").addEventListener("change", restartDay);
$("restarts").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("restart-error").textContent = "";
  try {
    await call("PUT", "api/updates/restarts", { every: $("restart-every").value, at: $("restart-at").value, day: Number($("restart-day").value) });
  } catch (e) {
    $("restart-error").textContent = e.message;
    return;
  }
  await load();
  $("next-restart").textContent = "Saved. " + $("next-restart").textContent;
});
for (const i of document.querySelectorAll("input[name=when]")) {
  i.addEventListener("change", () => act("PUT", "api/updates/choice", { ask: i.value === "ask" }));
}
load();
