"use strict";
const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

const labels = { "company.name": "Company name", "company.domain": "Company domain" };
const kinds = { security: "security", distribution: "distribution", m365: "M365 group", team: "team" };

function facts(dl, pairs) {
  dl.replaceChildren(...pairs.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
}

function rows(table, list, cells, empty) {
  const body = table.tBodies[0];
  body.replaceChildren(...list.map((x) => el("tr", {}, ...cells(x).map((c) => el("td", {}, c)))));
  if (!list.length) body.append(el("tr", {}, el("td", { colspan: table.tHead.rows[0].cells.length, class: "help" }, empty)));
}

function render(s) {
  $("checklist").replaceChildren(...s.checklist.map((c) => el("li", {}, c)));
  $("content").hidden = !s.loaded;
  $("status").textContent = s.loaded ? "The package is loaded" : "No export package is loaded";
  if (!s.loaded) return;
  const m = s.manifest;
  facts($("facts"), [["Created", new Date(m.created).toLocaleString("en-GB")], ["Sources", (m.sources || []).join(", ")],
    ["Tool", m.tool ? "ec-export " + m.tool : ""], ["Old AD domain", m.suggestions.adDomain], ["M365 tenant", m.suggestions.tenantDomain]]);
  $("warnings").replaceChildren(
    ...(s.netWarnings && s.netWarnings.length
      ? [el("h3", {}, "The network clashes with the old one"), el("ul", {}, ...s.netWarnings.map((w) => el("li", { class: "err" }, w)))] : []),
    ...(m.warnings && m.warnings.length
      ? [el("h3", {}, "Warnings from the export"), el("ul", {}, ...m.warnings.map((w) => el("li", {}, w)))] : []));
  facts($("answers"), [...Object.entries(labels).map(([id, l]) => [l, s.answers[id] || ""]), ["New network (from the installation)", s.subnet || ""]]);
  if (m.suggestions.subnet) $("answers").append(el("dt", {}, "Old network"), el("dd", {}, m.suggestions.subnet));

  $("users-sum").textContent = `${s.users} users in the package: ${s.importable} can be imported, ${s.disabled} disabled and ${s.system} built-in accounts, service accounts or guests that are left out.`;
  rows($("groups"), s.groups || [], (g) => [g.name, g.displayName || "", kinds[g.kind] || g.kind || "", String((g.members || []).length)], "No groups.");

  $("dns-help").textContent = `Records in the zone ${s.dnsDomain || "(unknown domain)"} that are added to the internal DNS when the DNS step runs. The conductor's own records and Microsoft 365 take precedence.`;
  rows($("dns"), s.dns || [], (r) => [r.name, r.type, r.value], "No records to carry over.");
  rows($("dns-internal"), s.dnsInternal || [], (r) => [r.name, r.type, r.value], "None.");
  const zones = Object.entries(s.zones || {});
  $("zones").textContent = zones.length ? "Zones in the package: " + zones.map(([n, z]) => `${n} (${z.records} records${z.reverse ? ", reverse" : ""})`).join(", ") : "";

  rows($("dhcp"), s.dhcp || [], (d) => [`${d.subnet}${d.active ? "" : " (inactive)"}`, d.name,
    (d.reservations || []).map((r) => `${r.name} ${r.ip}`).join(", ")], "No DHCP in the package.");

  const comps = (s.computers || []).filter((c) => !c.disabled);
  const os = new Map();
  for (const c of comps) os.set(c.os || "(unknown)", (os.get(c.os || "(unknown)") || 0) + 1);
  rows($("os"), [...os].sort((a, b) => b[1] - a[1]), ([n, c]) => [n, String(c)], "No computers in the package.");
  const servers = comps.filter((c) => c.server).map((c) => c.name);
  $("servers").textContent = servers.length ? "Servers: " + servers.join(", ") : "";

  $("m365-card").hidden = !(s.domains || []).length && !(s.licenses || []).length;
  facts($("m365"), [...(s.domains || []).map((d) => ["Domain", d.name + (d.verified ? " (verified)" : "")]),
    ...(s.licenses || []).map((l) => ["Licence " + l.sku, `${l.consumed} of ${l.enabled} in use`])]);
}

async function load() {
  const r = await fetch("api/export");
  if (!r.ok) { $("status").textContent = "Could not get the package"; $("status").className = "conn down"; return; }
  render(await r.json());
}

$("upload").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("upload-err").textContent = "";
  const file = $("file").files[0];
  if (!file) return;
  const btn = ev.submitter; if (btn) btn.disabled = true;
  try {
    const r = await fetch("api/export", { method: "POST", body: file, headers: { "X-Losenfras": encodeURIComponent($("pass").value) } });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    $("pass").value = ""; $("file").value = "";
    render(data);
    await loadDocs();
  } catch (e) { $("upload-err").textContent = e.message; }
  if (btn) btn.disabled = false;
});

let armed = false;
$("remove").addEventListener("click", async () => {
  if (!armed) { armed = true; $("remove").textContent = "Confirm"; return; }
  armed = false; $("remove").textContent = "Remove the package";
  await fetch("api/export", { method: "DELETE" });
  await load();
});
$("remove").addEventListener("blur", () => { armed = false; $("remove").textContent = "Remove the package"; });
load();

// Crisis documents
let docsTimer;
async function docs(path = "", options = {}) {
  $("docs-err").textContent = "";
  try {
    const r = await fetch("api/documents" + path, options);
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    renderDocs(data);
    return true;
  } catch (e) { $("docs-err").textContent = e.message; return false; }
}
const loadDocs = () => docs();

function renderDocs(s) {
  const kinds = new Map(s.kinds.map((k) => [k.id, k.title]));
  if (!$("doc-kind").options.length) $("doc-kind").append(...s.kinds.map((k) => el("option", { value: k.id }, k.title)));
  rows($("docs"), s.documents, (d) => {
    const box = el("input", { type: "checkbox", "aria-label": "Publish " + d.title + " on the intranet", onchange: (ev) =>
      docs("/" + d.id, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ publish: ev.target.checked }) }).then((ok) => { if (!ok) box.checked = d.publish; }) });
    box.checked = d.publish;
    const remove = el("button", { type: "button", class: "danger", "aria-label": "Remove " + d.title, onclick: () => {
      if (remove.dataset.sure) docs("/" + d.id, { method: "DELETE" });
      else { remove.dataset.sure = "1"; remove.textContent = "Confirm"; }
    } }, "Remove");
    return [el("a", { href: "api/documents/" + d.id }, d.title), kinds.get(d.kind) || "",
      el("label", { class: "check" }, box, d.published ? (d.publish ? "published" : "being taken away") : (d.publish ? "waiting" : "no")), remove];
  }, "No documents.");
  $("docs-pending").textContent = s.pending || "";
  clearTimeout(docsTimer);
  // Only redraw on its own while something is on its way.
  if (s.pending) docsTimer = setTimeout(loadDocs, 5000);
}

$("doc-add").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const file = $("doc-file").files[0];
  if (file && await docs("?" + new URLSearchParams({ kind: $("doc-kind").value, name: file.name }), { method: "POST", body: file })) $("doc-file").value = "";
});
loadDocs();

// Packages from the scheduled collection
let collectedTimer;
async function collected(path = "", options = {}) {
  $("collected-err").textContent = "";
  try {
    const r = await fetch("api/intake" + path, options);
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    return data;
  } catch (e) { $("collected-err").textContent = e.message; return null; }
}

function size(n) { return n < 1e6 ? Math.max(1, Math.round(n / 1e3)) + " kB" : (n / 1e6).toFixed(1) + " MB"; }

// renderGoing shows how it goes after Load and start.
function renderGoing(g) {
  const box = $("going");
  box.hidden = !g;
  if (!g) { box.replaceChildren(); return; }
  if (g.waiting) {
    box.replaceChildren(el("h2", {}, "The package is loaded"),
      el("p", {}, "The users get their accounts as soon as the directory is running. ", el("a", { href: "./" }, "Follow the plan and answer its questions"), "."),
      g.error ? el("p", { class: "err" }, "Trying again: " + g.error) : "");
    return;
  }
  const a = g.accounts, download = () => {
    const lines = ["username;password", ...a.created.map((r) => `${r.uid};${r.password}`)];
    const link = el("a", { href: URL.createObjectURL(new Blob(["\ufeff" + lines.join("\r\n")], { type: "text/csv" })), download: "initial-passwords.csv" });
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  box.replaceChildren(
    el("h2", {}, `${a.created.length} accounts created`),
    el("p", {}, [a.existing ? `${a.existing} already existed and were left alone.` : "",
      a.gone.length ? `In the directory but not in the package: ${a.gone.join(", ")}. If any of them has left, remove the account under Users.` : ""].filter(Boolean).join(" ")),
    g.error ? el("p", { class: "err" }, g.error) : "",
    a.failed.length ? el("ul", { class: "err" }, ...a.failed.map((r) => el("li", {}, `${r.uid || r.name}: ${r.error}`))) : "",
    a.created.length ? el("p", {}, "Print or download the initial passwords and hand them over in person. They are removed from the conductor when you press the last button.") : "",
    a.created.length ? el("table", {}, el("tbody", {}, ...a.created.map((r) => el("tr", {}, el("td", {}, r.name), el("td", {}, r.uid), el("td", { class: "pw" }, r.password))))) : "",
    el("div", { class: "actions" },
      a.created.length ? el("button", { type: "button", onclick: download }, "Download CSV") : "",
      a.created.length ? el("button", { type: "button", onclick: () => window.print() }, "Print") : "",
      el("button", { type: "button", class: "primary", onclick: async () => {
        const r = await fetch("api/intake/passwords", { method: "DELETE" });
        if (r.ok) renderGoing(null); else $("collected-err").textContent = "The passwords could not be removed";
      } }, a.created.length ? "I have saved the passwords" : "Close")));
}

function renderCollected(s) {
  renderGoing(s.going);
  rows($("packages"), s.packages, (p) => {
    const use = async (ev, query) => {
      const btns = ev.target.parentElement.querySelectorAll("button");
      btns.forEach((b) => { b.disabled = true; });
      const data = await collected("/" + p.from + "/" + encodeURIComponent(p.name) + query,
        { method: "POST", headers: { "X-Losenfras": encodeURIComponent($("collected-pass").value) } });
      btns.forEach((b) => { b.disabled = false; });
      if (!data) { $("collected-pass").focus(); return; }
      $("collected-pass").value = "";
      render(data);
      await loadDocs();
      if (query) await loadCollected();
    };
    const btns = el("div", { class: "actions" },
      el("button", { type: "button", class: p === s.packages[0] ? "primary" : "", onclick: (ev) => use(ev, "?start") }, "Load and start"),
      el("button", { type: "button", onclick: (ev) => use(ev, "") }, "Only load"));
    return [new Date(p.time).toLocaleString("en-GB"), p.from === "stick" ? "the USB stick" : "the receiver", size(p.size), btns];
  }, "No collected packages.");
  $("collected-pass-row").hidden = !s.packages.length;
  if (document.activeElement !== $("receiver-addr")) $("receiver-addr").value = s.address;
  $("receiver-save").textContent = s.on ? "Save address" : "Turn on";
  $("receiver-off").hidden = !s.on;
  $("receiver-status").textContent = !s.on ? "Off. Nothing is open to the internet for it."
    : s.waiting || !s.code && "Enter the address that reaches the router from the internet to get the code for the collector." || `On. The firewall lets TCP ${s.port} in to it. If the router is behind another firewall, forward the port to it there.`;
  $("receiver-code").hidden = !s.code;
  $("code").value = s.code || "";
  clearTimeout(collectedTimer);
  if (s.waiting || (s.going && s.going.waiting)) collectedTimer = setTimeout(loadCollected, 5000);
}
async function loadCollected() { const s = await collected(); if (s) renderCollected(s); }

async function setReceiver(on) {
  const s = await collected("", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ on, address: $("receiver-addr").value }) });
  if (s) { $("receiver-addr").blur(); renderCollected(s); }
}
$("load-collected").addEventListener("submit", (ev) => ev.preventDefault());
$("receiver").addEventListener("submit", (ev) => { ev.preventDefault(); setReceiver(true); });
$("receiver-off").addEventListener("click", () => setReceiver(false));
$("copy-code").addEventListener("click", () => {
  // The GUI is on http, where the clipboard API does not exist.
  $("code").select();
  if (!document.execCommand("copy")) return;
  $("copy-code").textContent = "Copied";
  setTimeout(() => { $("copy-code").textContent = "Copy"; }, 2000);
});
loadCollected();
