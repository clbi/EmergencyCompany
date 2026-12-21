"use strict";
const $ = (s) => document.querySelector(s);
let contacts = [];

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  Object.assign(e, props || {});
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

async function call(method, path, body) {
  const opt = { method, headers: { "X-Requested-With": "intranet" } };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  if (r.status === 204) return null;
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

// Letters without accents and digits without separators, so that "070-123"
// finds "+46 (0)70 123".
const fold = (s) => (s || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
const digits = (s) => (s || "").replace(/\D/g, "").replace(/^0/, "");

function matches(c, q) {
  const words = fold(q).split(/\s+/).filter(Boolean);
  const text = fold([c.name, c.uid, c.title, c.mail].join(" "));
  if (words.every((w) => text.includes(w))) return true;
  return /^[\d\s()+-]+$/.test(q) && digits(q) !== "" && digits((c.phone || "").replace("(0)", "")).includes(digits(q));
}

// The number to dial: the first number in the text, without separators and
// the (0) after a country code.
const dial = (p) => (p.replace("(0)", "").match(/\+?\d[\d\s()./-]*/) || [""])[0].replace(/[^\d+]/g, "");

function render() {
  const chat = $("#list thead").rows[0].cells.length === 5;
  const found = contacts.filter((c) => matches(c, $("#search").value));
  $("#list tbody").replaceChildren(...found.map((c) => el("tr", {},
    el("td", { className: "name" }, c.name),
    el("td", {}, c.title || ""),
    el("td", {}, c.phone ? el("a", { href: "tel:" + dial(c.phone) }, c.phone) : ""),
    el("td", {}, c.mail ? el("a", { href: "mailto:" + c.mail }, c.mail) : ""),
    chat ? el("td", {}, c.chat ? el("a", { href: c.chat, target: "_blank", rel: "noopener" }, "@" + c.uid) : "@" + c.uid) : null)));
  $("#list").hidden = found.length === 0;
  $("#none").hidden = found.length > 0;
}

async function load() {
  try {
    contacts = await call("GET", "/api/contacts");
    render();
  } catch (e) { $("#msg").textContent = e.message; }
}

$("#search").addEventListener("input", render);
$("#print").addEventListener("click", () => { $("#search").value = ""; render(); window.print(); });
$("#logout").addEventListener("click", async () => { await call("POST", "/logout"); location.href = "/login"; });
$("#settings-form")?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    await call("PUT", "/api/settings", { chatTeam: $("#team").value });
    $("#settings-msg").textContent = "Saved.";
    await load();
  } catch (e) { $("#settings-msg").textContent = e.message; }
});
load();
