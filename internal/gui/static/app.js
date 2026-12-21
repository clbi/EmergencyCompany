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

function render() {
  const list = $("steps");
  list.replaceChildren(...order.map((id) => {
    const s = steps.get(id);
    const bar = el("div", { class: "bar" }, el("div"));
    bar.firstChild.style.width = Math.round(s.progress * 100) + "%";
    return el("li", { class: "step " + s.state.replaceAll(" ", "-") },
      el("div", { class: "row" }, el("span", { class: "title" }, s.title || s.id), el("span", { class: "state" }, s.state)),
      s.message ? el("div", { class: "msg" }, ...linkify(s.message)) : null,
      s.state === "running" ? bar : null,
      s.error ? el("div", { class: "err" }, s.error) : null,
      s.state === "failed" ? el("button", { onclick: () => retry(s.id) }, "Try again") : null);
  }));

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
  $("overall").textContent = all.length ? `${done} of ${all.length} steps done` : "Waiting for the plan…";
  $("overall-bar").style.width = all.length ? Math.round((total / all.length) * 100) + "%" : "0";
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

async function retry(id) {
  await fetch(`api/steps/${encodeURIComponent(id)}/retry`, { method: "POST" });
}

function connect() {
  const es = new EventSource("api/events");
  es.addEventListener("open", () => { $("conn").textContent = "Connected"; $("conn").className = "conn"; });
  es.addEventListener("error", () => { $("conn").textContent = "Lost the connection, trying again…"; $("conn").className = "conn down"; });
  es.addEventListener("snapshot", (e) => { for (const s of JSON.parse(e.data)) update(s); render(); loadAnswered(); });
  es.addEventListener("step", (e) => { update(JSON.parse(e.data)); render(); loadAnswered(); });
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
