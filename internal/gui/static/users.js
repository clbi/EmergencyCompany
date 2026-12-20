"use strict";
const $ = (id) => document.getElementById(id);
let users = [], groups = [], editing = null, previewRows = null;

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, ""); else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

async function api(method, path, body, raw) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.body = raw ? body : JSON.stringify(body);
    opts.headers["Content-Type"] = raw ? "text/csv" : "application/json";
  }
  const r = await fetch("api/katalog/" + path, opts);
  if (r.status === 204) return null;
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(data.error || r.statusText); e.status = r.status; throw e; }
  return data;
}

async function load() {
  try {
    [users, groups] = await Promise.all([api("GET", "users"), api("GET", "groups")]);
  } catch (e) {
    $("main").hidden = true;
    $("status").textContent = e.status === 503 ? e.message : "Kunde inte hämta katalogen: " + e.message;
    $("status").className = "conn down";
    setTimeout(load, 5000);
    return;
  }
  $("status").textContent = `${users.length} användare, ${groups.length} grupper`;
  $("status").className = "conn";
  $("main").hidden = false;
  render();
}

const groupsOf = (uid) => groups.filter((g) => (g.members || []).includes(uid)).map((g) => g.cn);

function render() {
  $("users").tBodies[0].replaceChildren(...users.map((u) => el("tr", { class: u.disabled ? "disabled" : "" },
    el("td", {}, u.uid),
    el("td", {}, [u.givenName, u.surname].join(" ") + (u.disabled ? " (inaktiverad)" : "")),
    el("td", {}, u.mail || ""),
    el("td", {}, groupsOf(u.uid).join(", ")),
    el("td", { class: "actions" },
      el("button", { onclick: () => edit(u) }, "Ändra"),
      el("button", { onclick: () => newPassword(u.uid) }, "Nytt lösenord"),
      confirmButton("Ta bort", async () => { await api("DELETE", "users/" + encodeURIComponent(u.uid)); await load(); })))));
  if (!users.length) $("users").tBodies[0].append(el("tr", {}, el("td", { colspan: 5, class: "help" }, "Inga användare än.")));

  $("groups").replaceChildren(...groups.map((g) => el("li", {},
    el("strong", {}, g.cn), g.description ? " – " + g.description : "",
    el("span", { class: "help" }, ` (${(g.members || []).length} medlemmar)`), " ",
    confirmButton("Ta bort", async () => { await api("DELETE", "groups/" + encodeURIComponent(g.cn)); await load(); }))));

  const chosen = editing ? groupsOf(editing.uid) : [...$("user-groups").querySelectorAll("input:checked")].map((i) => i.value);
  $("user-groups").replaceChildren(el("legend", {}, "Grupper"), ...(groups.length ? groups.map((g) =>
    el("label", { class: "check" }, el("input", { type: "checkbox", value: g.cn, checked: chosen.includes(g.cn) }), " " + g.cn))
    : [el("span", { class: "help" }, "Skapa grupper nedan.")]));
}

// Knapp som kräver ett andra klick för att bekräfta.
function confirmButton(label, action) {
  const b = el("button", { class: "danger" }, label);
  let armed = false;
  b.addEventListener("click", async () => {
    if (!armed) { armed = true; b.textContent = "Bekräfta"; return; }
    b.disabled = true;
    try { await action(); } catch (e) { b.disabled = false; armed = false; b.textContent = label; alertErr(e); }
  });
  b.addEventListener("blur", () => { if (armed && !b.disabled) { armed = false; b.textContent = label; } });
  return b;
}

function alertErr(e) { $("status").textContent = e.message; $("status").className = "conn down"; }

function showSecret(rows) {
  const box = $("secret");
  box.replaceChildren(
    el("h2", {}, rows.length === 1 ? "Startlösenord" : "Startlösenord för importerade användare"),
    el("p", {}, "Lösenorden visas bara nu. Skriv ut, ladda ner eller lämna över dem innan du stänger rutan."),
    el("table", {}, el("tbody", {}, ...rows.map((r) => el("tr", {}, el("td", {}, r.uid), el("td", { class: "pw" }, r.password))))),
    el("div", { class: "actions" },
      el("button", { onclick: () => download(rows) }, "Ladda ner CSV"),
      el("button", { onclick: () => window.print() }, "Skriv ut"),
      el("button", { class: "primary", onclick: () => { box.hidden = true; box.replaceChildren(); } }, "Jag har sparat lösenorden")));
  box.hidden = false;
  box.scrollIntoView({ block: "start" });
}

function download(rows) {
  const lines = ["användarnamn;lösenord", ...rows.map((r) => `${r.uid};${r.password}`)];
  const a = el("a", { href: URL.createObjectURL(new Blob(["\ufeff" + lines.join("\r\n")], { type: "text/csv" })), download: "startlosenord.csv" });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function newPassword(uid) {
  try { const r = await api("POST", `users/${encodeURIComponent(uid)}/password`); showSecret([{ uid, password: r.password }]); }
  catch (e) { alertErr(e); }
}

function edit(u) {
  editing = u;
  const f = $("user-form");
  for (const k of ["givenName", "surname", "uid", "mail"]) f.elements[k].value = u[k] || "";
  f.elements.disabled.checked = !!u.disabled;
  f.elements.uid.readOnly = true;
  $("form-title").textContent = "Ändra " + u.uid;
  $("save").textContent = "Spara";
  $("cancel").hidden = false;
  render();
  f.elements.givenName.focus();
}

function resetForm() {
  editing = null;
  const f = $("user-form");
  f.reset();
  f.elements.uid.readOnly = false;
  delete f.elements.uid.dataset.touched;
  $("form-title").textContent = "Ny användare";
  $("save").textContent = "Skapa och generera lösenord";
  $("cancel").hidden = true;
  $("user-err").textContent = "";
  render();
}

// Föreslå användarnamn som förnamn.efternamn tills teknikern skriver eget.
function suggestUID() {
  const f = $("user-form");
  if (editing || f.elements.uid.dataset.touched) return;
  const norm = (s) => s.toLowerCase().replace(/[æä]/g, "a").replace(/[øö]/g, "o").replace(/ß/g, "ss")
    .normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, "");
  const parts = [norm(f.elements.givenName.value.split(/\s+/)[0] || ""), norm(f.elements.surname.value.replace(/\s+/g, ""))].filter(Boolean);
  f.elements.uid.value = parts.join(".").slice(0, 32);
}

async function saveUser(ev) {
  ev.preventDefault();
  const f = $("user-form");
  $("user-err").textContent = "";
  const uid = f.elements.uid.value.trim();
  const body = { givenName: f.elements.givenName.value.trim(), surname: f.elements.surname.value.trim(), mail: f.elements.mail.value.trim(), disabled: f.elements.disabled.checked, newPassword: !editing };
  const want = [...$("user-groups").querySelectorAll("input:checked")].map((i) => i.value);
  try {
    const res = await api("PUT", "users/" + encodeURIComponent(uid), body);
    for (const g of groups) {
      const has = (g.members || []).includes(uid), should = want.includes(g.cn);
      if (has === should) continue;
      const members = should ? [...(g.members || []), uid] : g.members.filter((m) => m !== uid);
      await api("PUT", "groups/" + encodeURIComponent(g.cn), { ...g, members });
    }
    if (res.password) showSecret([{ uid: res.uid, password: res.password }]);
    resetForm();
    await load();
  } catch (e) { $("user-err").textContent = e.message; }
}

async function saveGroup(ev) {
  ev.preventDefault();
  const f = $("group-form");
  $("group-err").textContent = "";
  try {
    await api("PUT", "groups/" + encodeURIComponent(f.elements.cn.value.trim()), { description: f.elements.description.value.trim(), members: [] });
    f.reset();
    await load();
  } catch (e) { $("group-err").textContent = e.message; }
}

async function previewCSV() {
  const file = $("csv").files[0];
  if (file) await preview(await file.text());
}

// Exportpaketet från ec-export har användarna i samma CSV-format.
async function previewExport() {
  const r = await fetch("api/export/anvandare.csv");
  if (!r.ok) { $("import-err").textContent = "Inget exportpaket är inläst"; return; }
  $("csv").value = "";
  await preview(await r.text());
}

async function preview(text) {
  $("import-err").textContent = "";
  $("preview").replaceChildren();
  try {
    previewRows = await api("POST", "import/preview", text, true);
  } catch (e) { $("import-err").textContent = e.message; return; }
  const ok = previewRows.filter((r) => !(r.errors && r.errors.length));
  $("preview").replaceChildren(
    el("table", {}, el("thead", {}, el("tr", {}, ...["Rad", "Användarnamn", "Namn", "E-post", "Grupper", "Status"].map((h) => el("th", {}, h)))),
      el("tbody", {}, ...previewRows.map((r) => el("tr", { class: r.errors && r.errors.length ? "bad" : "" },
        el("td", {}, String(r.line)), el("td", {}, r.uid + (r.generatedUid ? " *" : "")), el("td", {}, `${r.givenName} ${r.surname}`),
        el("td", {}, r.mail || ""), el("td", {}, (r.groups || []).join(", ")),
        el("td", {}, r.errors && r.errors.length ? r.errors.join("; ") : "OK"))))),
    previewRows.some((r) => r.generatedUid) ? el("p", { class: "help" }, "* användarnamnet är föreslaget utifrån namnet.") : null,
    el("div", { class: "actions" },
      el("button", { class: "primary", disabled: !ok.length, onclick: runImport }, `Importera ${ok.length} av ${previewRows.length} användare`),
      el("button", { onclick: () => { $("csv").value = ""; $("preview").replaceChildren(); } }, "Avbryt")));
}

async function runImport(ev) {
  ev.target.disabled = true;
  try {
    const res = await api("POST", "import", previewRows);
    const done = res.filter((r) => r.password);
    const failed = res.filter((r) => r.error);
    $("preview").replaceChildren(el("p", {}, `${done.length} användare skapade.`),
      failed.length ? el("ul", { class: "err" }, ...failed.map((r) => el("li", {}, `Rad ${r.line} (${r.uid || r.name}): ${r.error}`))) : null);
    $("csv").value = "";
    if (done.length) showSecret(done);
    await load();
  } catch (e) { $("import-err").textContent = e.message; ev.target.disabled = false; }
}

$("user-form").addEventListener("submit", saveUser);
$("user-form").elements.givenName.addEventListener("input", suggestUID);
$("user-form").elements.surname.addEventListener("input", suggestUID);
$("user-form").elements.uid.addEventListener("input", (e) => { e.target.dataset.touched = "1"; });
$("cancel").addEventListener("click", resetForm);
$("group-form").addEventListener("submit", saveGroup);
$("csv").addEventListener("change", previewCSV);
$("from-export").addEventListener("click", previewExport);
fetch("api/export").then((r) => (r.ok ? r.json() : {})).then((s) => {
  if (!s.loaded) return;
  $("from-export").hidden = false;
  $("from-export").textContent = `Hämta ${s.importable} användare från exportpaketet`;
}).catch(() => {});
load();
