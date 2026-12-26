"use strict";
const steps = new Map();
const order = [];
const $ = (id) => document.getElementById(id);
// Suggested answers from an imported export package, by question ID.
let suggestions = {};

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

// linkify makes https addresses in a text clickable.
function linkify(text) {
  return text.split(/(https:\/\/[^\s,;)]+[^\s,;.)])/).map((part, i) =>
    i % 2 ? el("a", { href: part, target: "_blank", rel: "noopener" }, part) : part);
}

function update(s) {
  if (!steps.has(s.id)) order.push(s.id);
  steps.set(s.id, s);
}

// The marks in front of the steps; the spinner of a running step is drawn in the stylesheet.
const glyphs = { done: "✓", failed: "!", "waiting for answer": "?" };
const className = (s) => s.state.replaceAll(" ", "-");
// What is drawn for each step, by ID. A step is only drawn again when it changes, so
// that the animations run to their end.
const drawn = new Map();

function drawStep(id, i) {
  const s = steps.get(id);
  let d = drawn.get(id);
  if (d && d.step === s) return;
  if (!d) {
    d = { cell: el("div", { class: "cell" }, el("i")), li: null, step: null };
    d.cell.style.setProperty("--i", i);
    d.cell.addEventListener("click", () => point(id));
    $("cells").append(d.cell);
    drawn.set(id, d);
  }
  const before = d.step;
  const changed = before && before.state !== s.state;
  d.step = s;
  d.cell.className = "cell " + className(s) + (s.state === "done" && (changed || d.cell.classList.contains("lit")) ? " lit" : "");
  d.cell.style.setProperty("--fill", s.state === "done" ? 1 : s.progress);
  d.cell.dataset.tipTitle = s.title || s.id;
  d.cell.dataset.tip = s.state === "running" ? `running, ${Math.round(s.progress * 100)}%` : s.state;

  const width = Math.round(s.progress * 100) + "%";
  if (before && !changed && s.state === "running" && !s.error && !before.error) {
    // Only the progress has moved.
    d.bar.firstChild.style.width = width;
    d.msg.replaceChildren(...linkify(s.message || ""));
    return;
  }
  d.bar = el("div", { class: "bar" }, el("div"));
  d.bar.firstChild.style.width = width;
  d.msg = el("div", { class: "msg" }, ...linkify(s.message || ""));
  const li = el("li", { class: "step " + className(s) + (changed ? " changed" : "") },
    glyphs[s.state] ? el("span", { class: "glyph", "aria-hidden": "true" }, glyphs[s.state]) : null,
    el("div", { class: "row" }, el("span", { class: "title" }, s.title || s.id), el("span", { class: "state" }, s.state)),
    d.msg,
    s.state === "running" ? d.bar : null,
    s.error ? el("div", { class: "err" }, s.error) : null,
    s.state === "failed" ? el("button", { onclick: () => retry(s.id) }, "Try again") : null);
  if (d.li) d.li.replaceWith(li); else $("steps").append(li);
  d.li = li;
}

// point goes to a step in the list from its cell.
function point(id) {
  const li = drawn.get(id).li;
  li.scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  li.classList.remove("changed", "pointed");
  void li.offsetWidth; // Starts the animation again.
  li.classList.add("pointed");
}

let wasDone = null;
function render() {
  order.forEach(drawStep);

  const qs = $("questions");
  const open = order.map((id) => steps.get(id)).filter((s) => s.question);
  // Don't redraw a question the technician is answering.
  const shown = new Set([...qs.children].map((c) => c.dataset.q));
  const wanted = new Set(open.map((s) => s.question.id));
  for (const c of [...qs.children]) if (!wanted.has(c.dataset.q)) c.remove();
  for (const s of open) if (!shown.has(s.question.id)) qs.append(question(s));

  const all = order.map((id) => steps.get(id));
  const done = all.filter((s) => s.state === "done").length;
  const total = all.reduce((a, s) => a + (s.state === "done" ? 1 : s.progress), 0);
  const failed = all.filter((s) => s.state === "failed").length;
  const planDone = all.length > 0 && done === all.length;
  // Not 100 until everything is done.
  const percent = !all.length ? 0 : planDone ? 100 : Math.min(99, Math.round((total / all.length) * 100));
  $("headline").textContent = planDone ? "The company is up and running" : open.length ? "Your answer is needed"
    : failed ? "A step needs attention" : "Rebuilding the company";
  $("overall").textContent = all.length ? `${done} of ${all.length} steps done` : "Waiting for the plan…";
  $("percent").textContent = all.length ? percent + "%" : "";
  $("cells").setAttribute("aria-valuenow", percent);
  document.title = (open.length ? "Question – " : all.length && !planDone ? percent + "% – " : "") + "EmergencyCompany";
  // Light runs through the cells when the last step is done.
  $("cells").classList.toggle("finished", planDone && (wasDone === false || $("cells").classList.contains("finished")));
  if (all.length) wasDone = planDone;
}

function question(s) {
  const q = s.question;
  const id = "q-" + q.id;
  const input = q.choices && q.choices.length
    ? el("select", { id }, ...q.choices.map((c) => el("option", { value: c }, c)))
    : el("input", { id, type: "text", autocomplete: "off" });
  if (q.default) input.value = q.default;
  input.addEventListener("input", () => { input.dataset.touched = "1"; });
  if (suggestions[q.id] && !q.choices) { input.value = suggestions[q.id]; input.dataset.suggested = "1"; }
  const err = el("div", { class: "err", role: "alert" });
  const form = el("form", { onsubmit: async (ev) => {
    ev.preventDefault();
    err.textContent = "";
    const r = await fetch("api/answers", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ questionId: q.id, value: input.value }) });
    if (!r.ok) err.textContent = (await r.json().catch(() => ({}))).error || "Could not send the answer";
  } }, input, el("button", { class: "primary", type: "submit" }, "Answer"), err);
  const hint = el("p", { class: "help suggested" }, "Suggested by the export package. Change it if it is not right.");
  hint.hidden = !input.dataset.suggested;
  const box = el("div", { class: "question" },
    el("label", { for: id }, q.prompt),
    q.help ? el("p", { class: "help" }, ...linkify(q.help)) : null,
    hint, form);
  box.dataset.q = q.id;
  setTimeout(() => input.focus(), 0);
  return box;
}

// Answered questions with the button "Change answer". The list is fetched again when a step
// changes, but not while the technician confirms a change.
let answeredTimer = null;
let confirming = null;
function loadAnswered() {
  clearTimeout(answeredTimer);
  answeredTimer = setTimeout(async () => {
    if (confirming) return;
    const r = await fetch("api/answers").catch(() => null);
    if (!r || !r.ok) return;
    renderAnswered(await r.json());
  }, 300);
}

function renderAnswered(list) {
  list = list || [];
  const ul = $("answered");
  $("answered-box").hidden = !list.length;
  ul.replaceChildren(...list.map((a) => {
    const err = el("div", { class: "err", role: "alert" });
    const li = el("li", { class: "answer" },
      el("div", { class: "row" }, el("span", {}, a.prompt), el("strong", { class: "mono" }, a.value)));
    if (a.blocked) {
      li.append(el("div", { class: "help" }, a.blocked));
      return li;
    }
    const warn = el("div", { class: "confirm", hidden: "" },
      el("p", {}, ((a.rerun || []).length > 1 ? "The steps " : "The step ") + (a.rerun || []).join(", ") + " will run again and the question is asked again."),
      el("button", { class: "primary", onclick: async () => {
        err.textContent = "";
        const r = await fetch(`api/answers/${encodeURIComponent(a.id)}/change`, { method: "POST" });
        confirming = null;
        if (!r.ok) err.textContent = (await r.json().catch(() => ({}))).error || "Could not change the answer";
        loadAnswered();
      } }, "Yes, change the answer"),
      el("button", { onclick: () => { warn.hidden = true; confirming = null; loadAnswered(); } }, "Cancel"));
    li.append(el("button", { onclick: () => { warn.hidden = false; confirming = a.id; } }, "Change answer"), warn, err);
    return li;
  }));
}

// What is left to configure by hand. The box opens by itself when the plan is
// done; after that the technician decides whether it is open.
let remaining = [];
let remainingShown = "";
let remainingTimer = null;
let remainingOpened = false;
function loadRemaining(delay = 300) {
  clearTimeout(remainingTimer);
  remainingTimer = setTimeout(async () => {
    const r = await fetch("api/remaining").catch(() => null);
    if (r && r.ok) {
      remaining = await r.json();
      renderRemaining();
    }
    loadRemaining(30000);
  }, delay);
}

function renderRemaining() {
  const box = $("remaining-box");
  box.hidden = !remaining.length;
  const planDone = order.length > 0 && order.every((id) => steps.get(id).state === "done");
  const left = remaining.filter((i) => !i.done).length;
  const things = left + (left === 1 ? " thing" : " things");
  $("remaining-title").textContent = !left ? (planDone ? "The installation is done and everything is configured" : "Nothing left to configure by hand so far")
    : planDone ? `The installation is done. ${things} left to configure` : `${things} to configure by hand, so far`;
  box.classList.toggle("ready", planDone && left > 0);
  if (planDone && left && !remainingOpened) box.open = remainingOpened = true;
  // What is left comes first, in the order from the conductor.
  const items = [...remaining.filter((i) => !i.done), ...remaining.filter((i) => i.done)];
  // An unchanged list is left alone: new elements would take the focus from the one
  // a keyboard user is on, and the next Tab would lead to another item.
  const shown = JSON.stringify(items);
  if (shown === remainingShown) return;
  remainingShown = shown;
  $("remaining").replaceChildren(...items.map((i) => el("li", { class: "item" + (i.done ? " done" : "") },
    el("div", { class: "row" },
      el("span", { class: "title" }, (i.done ? "✓ " : "") + i.title),
      !i.done || i.marked ? el("button", { onclick: () => markRemaining(i.id, !i.done) }, i.done ? "Undo" : i.detected ? "Not needed" : "Mark as done") : null),
    i.done ? null : el("div", { class: "help" }, i.help),
    i.status ? el("div", { class: "help" }, "Now: " + i.status) : null,
    i.done || !i.links ? null : el("div", { class: "links" }, ...i.links.map((l) =>
      el("a", l.url.startsWith("https://") ? { href: l.url, target: "_blank", rel: "noopener" } : { href: l.url }, l.text))))));
}

async function markRemaining(id, done) {
  const r = await fetch(`api/remaining/${encodeURIComponent(id)}`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ done }) }).catch(() => null);
  $("remaining-err").textContent = r && r.ok ? "" : ((r && (await r.json().catch(() => ({}))).error) || "Could not save it");
  loadRemaining(0);
}

async function retry(id) {
  await fetch(`api/steps/${encodeURIComponent(id)}/retry`, { method: "POST" });
}

function connect() {
  const es = new EventSource("api/events");
  es.addEventListener("open", () => { $("conn").textContent = "Connected"; $("conn").className = "conn"; });
  es.addEventListener("error", () => { $("conn").textContent = "Lost the connection, trying again…"; $("conn").className = "conn down"; });
  es.addEventListener("snapshot", (e) => { for (const s of JSON.parse(e.data)) update(s); render(); loadAnswered(); loadRemaining(); });
  es.addEventListener("step", (e) => {
    const s = JSON.parse(e.data);
    // The list only changes when a step does, not with its progress.
    const changed = !steps.has(s.id) || steps.get(s.id).state !== s.state;
    update(s);
    render();
    loadAnswered();
    if (changed) loadRemaining();
  });
}
// Fetch the suggestions and fill in questions already shown, if the technician has not
// started typing.
fetch("api/export/forslag").then((r) => (r.ok ? r.json() : {})).then((s) => {
  suggestions = s || {};
  for (const box of $("questions").children) {
    const v = suggestions[box.dataset.q];
    const input = box.querySelector("input");
    if (!v || !input || input.dataset.touched) continue;
    input.value = v;
    box.querySelector(".suggested").hidden = false;
  }
}).catch(() => {});
connect();
