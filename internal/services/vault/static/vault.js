"use strict";
const $ = (s) => document.querySelector(s);
let items = [];
let services = [];
let editing = null;

async function call(method, path, body) {
  const opt = { method, headers: { "X-Requested-With": "valv" } };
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

function slug(s) {
  return s.toLowerCase().replace(/[åä]/g, "a").replace(/ö/g, "o").replace(/é/g, "e")
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "post";
}

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  Object.assign(e, props || {});
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

function render() {
  const q = $("#search").value.trim().toLowerCase();
  const list = $("#list");
  list.replaceChildren();
  const shown = items.filter((i) => !q || [i.title, i.username, i.url, i.note].join(" ").toLowerCase().includes(q));
  $("#empty").hidden = items.length > 0;
  for (const it of shown) {
    const secret = el("span", { className: "secret", textContent: "••••••••••" });
    const show = el("button", { type: "button", className: "ghost", textContent: "Visa" });
    const copy = el("button", { type: "button", className: "ghost", textContent: "Kopiera" });
    const edit = el("button", { type: "button", className: "ghost", textContent: "Ändra" });
    const del = el("button", { type: "button", className: "danger", textContent: "Ta bort" });
    show.onclick = async () => {
      if (show.textContent === "Dölj") { secret.textContent = "••••••••••"; show.textContent = "Visa"; return; }
      try { secret.textContent = (await call("GET", "/api/delat/" + it.name)).value; show.textContent = "Dölj"; }
      catch (e) { $("#msg").textContent = e.message; }
    };
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText((await call("GET", "/api/delat/" + it.name)).value);
        copy.textContent = "Kopierat"; setTimeout(() => (copy.textContent = "Kopiera"), 1500);
      } catch (e) { $("#msg").textContent = e.message; }
    };
    edit.onclick = () => openEdit(it);
    del.onclick = async () => {
      if (!confirm("Ta bort " + it.title + "?")) return;
      try { await call("DELETE", "/api/delat/" + it.name); await load(); }
      catch (e) { $("#msg").textContent = e.message; }
    };
    const link = it.url ? el("a", { href: it.url, textContent: it.url, rel: "noopener noreferrer", target: "_blank" }) : null;
    list.append(el("li", {},
      el("div", { className: "top" }, el("b", { textContent: it.title }),
        el("small", { textContent: "Ändrad " + new Date(it.updated).toLocaleDateString("sv-SE") + " av " + it.updatedBy })),
      it.username ? el("div", { textContent: "Användarnamn: " + it.username }) : null,
      el("div", { className: "row" }, secret),
      link, it.note ? el("small", { textContent: it.note }) : null,
      el("div", { className: "actions" }, show, copy, edit, del)));
  }
}

// Tjänsternas lösenord (bara för administratörer): kan visas och kopieras
// men inte ändras. Varje visning loggas och larmar i socd.
function renderServices() {
  const q = $("#search").value.trim().toLowerCase();
  const list = $("#services");
  list.replaceChildren();
  for (const it of services.filter((i) => !q || [i.title, i.name, i.username, i.note].join(" ").toLowerCase().includes(q))) {
    const secret = el("span", { className: "secret", textContent: "••••••••••" });
    const show = el("button", { type: "button", className: "ghost", textContent: "Visa" });
    const copy = el("button", { type: "button", className: "ghost", textContent: "Kopiera" });
    show.onclick = async () => {
      if (show.textContent === "Dölj") { secret.textContent = "••••••••••"; show.textContent = "Visa"; return; }
      try { secret.textContent = (await call("GET", "/api/tjanster/" + it.name)).value; show.textContent = "Dölj"; }
      catch (e) { $("#msg").textContent = e.message; }
    };
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText((await call("GET", "/api/tjanster/" + it.name)).value);
        copy.textContent = "Kopierat"; setTimeout(() => (copy.textContent = "Kopiera"), 1500);
      } catch (e) { $("#msg").textContent = e.message; }
    };
    list.append(el("li", {},
      el("div", { className: "top" }, el("b", { textContent: it.title }), el("small", { textContent: "tjanster/" + it.name })),
      it.username ? el("div", { textContent: "Användarnamn: " + it.username }) : null,
      el("div", { className: "row" }, secret),
      it.note ? el("small", { textContent: it.note }) : null,
      el("div", { className: "actions" }, show, copy)));
  }
}

async function loadServices() {
  services = await call("GET", "/api/tjanster");
  // Lösenord med titel (som människor behöver) först.
  services.sort((a, b) => (a.title === a.name) - (b.title === b.name) || a.title.localeCompare(b.title, "sv"));
  $("#services-card").hidden = false;
  renderServices();
}

async function load() {
  items = await call("GET", "/api/delat");
  items.sort((a, b) => a.title.localeCompare(b.title, "sv"));
  render();
}

function openEdit(it) {
  editing = it || null;
  const f = $("#form");
  f.reset();
  $("#form-msg").textContent = "";
  $("#edit-title").textContent = it ? "Ändra " + it.title : "Nytt lösenord";
  $("#keep").hidden = !it;
  f.elements.value.required = !it;
  if (it) {
    f.elements.title.value = it.title; f.elements.username.value = it.username || "";
    f.elements.url.value = it.url || ""; f.elements.note.value = it.note || "";
  }
  $("#edit").showModal();
}

async function save(ev) {
  ev.preventDefault();
  const f = $("#form");
  const name = editing ? editing.name : slug(f.elements.title.value);
  if (!editing && items.some((i) => i.name === name)) {
    $("#form-msg").textContent = "Det finns redan ett lösenord med det namnet.";
    return;
  }
  try {
    await call("PUT", "/api/delat/" + name, {
      title: f.elements.title.value, username: f.elements.username.value, value: f.elements.value.value, url: f.elements.url.value, note: f.elements.note.value,
    });
    $("#edit").close();
    await load();
  } catch (e) { $("#form-msg").textContent = e.message; }
}

document.addEventListener("DOMContentLoaded", async () => {
  $("#search").oninput = () => { render(); if (services.length) renderServices(); };
  $("#new").onclick = () => openEdit(null);
  $("#cancel").onclick = () => $("#edit").close();
  $("#form").onsubmit = save;
  $("#gen").onclick = async () => { $("#form").elements.value.value = (await call("GET", "/api/generera")).value; };
  $("#logout").onclick = async () => { await call("POST", "/logout"); location.href = "/login"; };
  try {
    const me = await call("GET", "/api/behorighet");
    $("#me").textContent = me.user;
    await load();
    if (me.admin) await loadServices();
  } catch (e) { $("#msg").textContent = e.message; }
});
