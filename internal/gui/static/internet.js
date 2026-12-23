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

async function call(url, options) {
  const r = await fetch(url, options);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

const states = { ok: "works", warning: "check this", failed: "does not work", skipped: "not tested" };

function verdict(checks) {
  const failed = checks.find((c) => c.state === "failed");
  if (failed) return ["failed", `The connection does not work. Start with: ${failed.title}.`];
  if (checks.some((c) => c.state === "warning")) return ["warning", "The connection works, but there is something to look at."];
  return ["ok", "The internet connection works."];
}

function render(result) {
  const [state, text] = verdict(result.checks);
  $("verdict").className = "verdict " + state;
  $("verdict").textContent = `${text} Tested ${new Date(result.tested).toLocaleTimeString("en-GB")} on ${result.wan}.`;
  // The help is opened for the first problem; what comes after it often goes away with it.
  const start = result.checks.find((c) => c.state === "failed") || result.checks.find((c) => c.state === "warning");
  $("checks").replaceChildren(...result.checks.map((c) => el("li", { class: "check-item " + c.state },
    el("div", { class: "row" }, el("span", { class: "title" }, c.title), el("span", { class: "state" }, states[c.state] || c.state)),
    c.detail ? el("div", { class: "detail" }, c.detail) : null,
    c.help && c.help.length ? el("details", { open: c === start ? "" : null }, el("summary", {}, "What to try"),
      el("ol", {}, ...c.help.map((h) => el("li", {}, h)))) : null,
    c.fix === "dns" ? el("p", {}, el("button", { type: "button", onclick: fixDNS }, "Set up the company's DNS again")) : null)));
  // They appear one after the other, in the order they were tested.
  [...$("checks").children].forEach((c, i) => c.style.setProperty("--i", i));
}

async function fixDNS(ev) {
  const button = ev.target;
  button.disabled = true;
  $("error").textContent = "";
  try {
    await call("api/internet/dns", { method: "POST" });
    button.after(" Started. Test again when the step DNS is done on the Plan page.");
  } catch (e) {
    $("error").textContent = e.message;
    button.disabled = false;
  }
}

async function load() {
  try {
    const v = await call("api/internet");
    // What the technician has chosen is kept when the list is fetched again.
    const chosen = $("wan").value;
    $("wan").replaceChildren(...v.cards.map((c) => el("option", { value: c.name }, c.label)));
    $("wan").value = v.cards.some((c) => c.name === chosen) ? chosen : v.wan;
    $("test").hidden = !!v.note;
    $("note").textContent = v.note || "";
  } catch (e) {
    $("error").textContent = e.message;
  }
}

$("test").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const button = $("test").querySelector("button");
  button.disabled = true;
  $("error").textContent = "";
  $("checks").replaceChildren();
  $("verdict").className = "verdict busy";
  $("verdict").textContent = "Testing. It takes up to a minute if something does not answer…";
  try {
    render(await call("api/internet", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ wan: $("wan").value }) }));
  } catch (e) {
    $("verdict").className = "verdict";
    $("verdict").textContent = "";
    $("error").textContent = e.message;
  } finally {
    button.disabled = false;
  }
  // The cables may have been moved since the list was fetched.
  const error = $("error").textContent;
  await load();
  if (error) $("error").textContent = error;
});

load();
