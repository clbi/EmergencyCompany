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

async function getJSON(url) {
  const r = await fetch(url);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}

function when(t) {
  return new Date(t).toLocaleString("sv-SE", { dateStyle: "short", timeStyle: "short" });
}

async function showDiff(c, btn) {
  const pre = $("diff");
  if (!pre.hidden && pre.dataset.hash === c.hash) { pre.hidden = true; return; }
  btn.disabled = true;
  try {
    const d = await getJSON("api/miljo/historik/" + c.hash);
    pre.textContent = (c.meddelande ? c.meddelande + "\n\n" : "") + (d.diff || "(ingen skillnad i foretaget.yaml)");
    pre.dataset.hash = c.hash;
    pre.hidden = false;
    btn.closest("tr").after(el("tr", {}, el("td", { colspan: 4 }, pre)));
  } catch (e) {
    $("status").textContent = "Kunde inte visa ändringen: " + e.message;
  } finally {
    btn.disabled = false;
  }
}

async function load() {
  try {
    const [fil, log] = await Promise.all([getJSON("api/miljo"), getJSON("api/miljo/historik")]);
    $("status").textContent = "";
    $("fil").textContent = fil.fil || "Miljörepot är tomt än. Det fylls i när planen har kört sina första steg.";
    $("head").textContent = fil.head ? "Senaste commit " + fil.head.slice(0, 12) + "." : "";
    $("fel").hidden = fil.giltig !== false;
    $("fel").textContent = fil.fel || "";
    const tb = $("historik").tBodies[0];
    tb.replaceChildren();
    for (const c of log) {
      const btn = el("button", { type: "button" }, "Visa");
      btn.addEventListener("click", () => showDiff(c, btn));
      tb.append(el("tr", {},
        el("td", { class: "nowrap" }, when(c.tid)),
        el("td", {}, c.forfattare),
        el("td", {}, c.rubrik),
        el("td", { class: "actions" }, btn)));
    }
  } catch (e) {
    $("status").textContent = "Kunde inte hämta miljörepot: " + e.message;
    $("status").className = "conn down";
  }
}

load();
