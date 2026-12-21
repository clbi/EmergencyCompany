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

async function backa(c, btn) {
  if (!confirm("Backa miljön till " + c.hash.slice(0, 12) + " (" + c.rubrik + ")? De steg som berörs körs om.")) return;
  btn.disabled = true;
  try {
    const r = await fetch("api/miljo/backa", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ commit: c.hash }) });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || r.statusText);
    $("lasin-knapp").addEventListener("click", async () => {
  const file = $("lasin").files[0];
  if (!file) return;
  const btn = $("lasin-knapp");
  btn.disabled = true;
  try {
    const r = await fetch("api/miljo/fil", { method: "POST", headers: { "Content-Type": "application/yaml" }, body: await file.text() });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || r.statusText);
    $("status").textContent = "foretaget.yaml är inläst och stäms av.";
    load();
  } catch (e) {
    $("status").textContent = "Kunde inte läsa in filen: " + e.message;
  } finally {
    btn.disabled = false;
  }
});

load();
  } catch (e) {
    $("status").textContent = "Kunde inte backa: " + e.message;
    btn.disabled = false;
  }
}

function renderAvstamningar(a) {
  const short = (h) => (h ? h.slice(0, 12) : "–");
  $("takt").textContent = a.main && a.main !== a.avstamd
    ? "main (" + short(a.main) + ") är inte avstämd än. Senast avstämd version: " + short(a.avstamd) + "."
    : "Miljön stämmer med main (" + short(a.main) + ").";
  const g = a.gitserver || {};
  if (g.web) {
    $("takt").append(" Miljörepot finns på ", el("a", { href: g.web + "/foretaget/miljo", rel: "noopener", target: "_blank" }, g.web + "/foretaget/miljo"), ".");
    if (g.fel) $("takt").append(el("span", { class: "err" }, " Inte i takt med git-servern: " + g.fel));
    else if (g.fore) $("takt").append(" Dirigentens senaste ändringar har inte skickats till git-servern än.");
    if (g.krockar && g.krockar.length) $("takt").append(el("span", { class: "err" }, " Krockade med en ändring på git-servern: " + g.krockar.join(", ") + "."));
  }
  const tb = $("avstamningar").tBodies[0];
  tb.replaceChildren();
  for (const x of a.lista) {
    const state = x.tillstand + (x.fel ? ": " + x.fel : "");
    tb.append(el("tr", { class: x.tillstand === "misslyckad" || x.tillstand === "avvisad" ? "bad" : null },
      el("td", { class: "nowrap" }, when(x.start)),
      el("td", {}, short(x.commit) + " " + (x.rubrik || "")),
      el("td", {}, x.steg.length ? x.steg.join(", ") : "–"),
      el("td", {}, state)));
  }
  if (!a.lista.length) tb.append(el("tr", {}, el("td", { colspan: 4, class: "help" }, "Inga avstämningar sedan dirigenten startade.")));
}

let timer = null;

async function load() {
  clearTimeout(timer);
  try {
    const [fil, log, avst] = await Promise.all([getJSON("api/miljo"), getJSON("api/miljo/historik"), getJSON("api/miljo/avstamningar")]);
    renderAvstamningar(avst);
    $("status").textContent = "";
    $("fil").textContent = fil.fil || "Miljörepot är tomt än. Det fylls i när planen har kört sina första steg.";
    $("head").textContent = fil.head ? "Senaste commit " + fil.head.slice(0, 12) + "." : "";
    $("fel").hidden = fil.giltig !== false;
    $("fel").textContent = fil.fel || "";
    const tb = $("historik").tBodies[0];
    tb.replaceChildren();
    log.forEach((c, i) => {
      const btn = el("button", { type: "button" }, "Visa");
      btn.addEventListener("click", () => showDiff(c, btn));
      const back = i === 0 ? null : el("button", { type: "button" }, "Backa hit");
      if (back) back.addEventListener("click", () => backa(c, back));
      tb.append(el("tr", {},
        el("td", { class: "nowrap" }, when(c.tid)),
        el("td", {}, c.forfattare),
        el("td", {}, c.rubrik),
        el("td", { class: "actions" }, btn, back)));
    });
  } catch (e) {
    $("status").textContent = "Kunde inte hämta miljörepot: " + e.message;
    $("status").className = "conn down";
  }
  timer = setTimeout(poll, 10000);
}

// poll följer avstämningen utan att rita om historiken.
async function poll() {
  try {
    renderAvstamningar(await getJSON("api/miljo/avstamningar"));
  } catch (e) {
    $("status").textContent = "Kunde inte hämta avstämningen: " + e.message;
  }
  timer = setTimeout(poll, 10000);
}

$("lasin-knapp").addEventListener("click", async () => {
  const file = $("lasin").files[0];
  if (!file) return;
  const btn = $("lasin-knapp");
  btn.disabled = true;
  try {
    const r = await fetch("api/miljo/fil", { method: "POST", headers: { "Content-Type": "application/yaml" }, body: await file.text() });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.error || r.statusText);
    $("status").textContent = "foretaget.yaml är inläst och stäms av.";
    load();
  } catch (e) {
    $("status").textContent = "Kunde inte läsa in filen: " + e.message;
  } finally {
    btn.disabled = false;
  }
});

load();
