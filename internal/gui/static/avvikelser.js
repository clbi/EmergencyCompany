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
  const r = await fetch(url, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
  const out = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(out.error || r.statusText);
  return out;
}

function when(t) {
  return t && !t.startsWith("0001") ? new Date(t).toLocaleString("sv-SE", { dateStyle: "short", timeStyle: "short" }) : "aldrig";
}

async function act(url, a, btn) {
  for (const b of btn.closest("td").querySelectorAll("button")) b.disabled = true;
  try {
    await call("POST", url, { id: a.id });
    load();
  } catch (e) {
    $("status").textContent = e.message;
    for (const b of btn.closest("td").querySelectorAll("button")) b.disabled = false;
  }
}

async function load() {
  let d;
  try {
    d = await call("GET", "api/miljo/avvikelser");
  } catch (e) {
    $("status").textContent = "Kunde inte hämta avvikelserna: " + e.message;
    $("status").className = "conn down";
    return;
  }
  $("status").textContent = "";
  $("senast").textContent = "Senast kontrollerat: " + when(d.senast) + ".";
  $("kfel").hidden = !d.fel.length;
  $("kfel").textContent = d.fel.length ? "Kontroller som inte gick att göra: " + d.fel.join("; ") : "";
  const tb = $("avvikelser").tBodies[0];
  tb.replaceChildren();
  for (const a of d.lista) {
    const fix = el("button", { type: "button", class: "primary" }, "Rätta");
    fix.addEventListener("click", () => act("api/miljo/avvikelser/ratta", a, fix));
    let take = null;
    if (a.kanTaIn) {
      take = el("button", { type: "button" }, "Ta in i repot");
      take.addEventListener("click", () => act("api/miljo/avvikelser/ta-in", a, take));
    }
    tb.append(el("tr", { class: "bad" },
      el("td", { class: "nowrap" }, when(a.hittad)),
      el("td", {}, el("strong", {}, a.titel), el("div", { class: "help" }, a.detalj || "")),
      el("td", { class: "actions" }, fix, take)));
  }
  if (!d.lista.length) tb.append(el("tr", {}, el("td", { colspan: 3, class: "help" }, "Inga avvikelser. Miljön stämmer med foretaget.yaml.")));
}

$("kontrollera").addEventListener("click", async (ev) => {
  ev.target.disabled = true;
  try { await call("POST", "api/miljo/avvikelser/kontrollera"); } catch (e) { $("status").textContent = e.message; }
  ev.target.disabled = false;
  load();
});

load();
setInterval(load, 30000);
