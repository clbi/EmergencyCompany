"use strict";
const $ = (id) => document.getElementById(id);
let state = null;

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  e.append(...children.filter((c) => c != null));
  return e;
}

async function api(path, options = {}) {
  let r;
  try { r = await fetch("api/" + path, options); } catch (e) {
    $("lost").hidden = false;
    throw new Error("The guide has been closed.", { cause: e });
  }
  const data = r.status === 204 ? {} : await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(data.error || r.statusText); e.status = r.status; throw e; }
  return data;
}
const send = (method, data) => ({ method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });

// Steps
const steps = ["start", "systems", "documents", "finish", "auto"];
function show(step) {
  for (const s of steps) $(s).hidden = s !== step;
  for (const b of $("steps").children) b.toggleAttribute("aria-current", b.dataset.step === step);
  const current = $("steps").querySelector("[aria-current]");
  current.setAttribute("aria-current", "step");
  window.scrollTo(0, 0);
}
for (const b of document.querySelectorAll("[data-step],[data-go]")) b.addEventListener("click", () => show(b.dataset.step || b.dataset.go));

// Sources
const stateText = { running: "reading …", done: "done", failed: "failed" };
let timer;
function renderSources() {
  let running = state.auto.running;
  for (const form of document.querySelectorAll("form[data-source]")) {
    const s = state.sources[form.dataset.source];
    const busy = s.state === "running";
    running ||= busy;
    const tag = form.querySelector(".state");
    tag.textContent = stateText[s.state] ? "– " + stateText[s.state] : "";
    tag.className = "state " + s.state;
    form.querySelector("[type=submit]").disabled = busy;
    form.querySelector(".stop").hidden = !busy;
    const result = form.querySelector(".result");
    // Only redraw on change, so that the code can be selected and copied.
    const key = JSON.stringify(s);
    if (result.dataset.key === key) continue;
    result.dataset.key = key;
    result.replaceChildren(
      ...(s.code ? [el("p", {}, "Open ", el("a", { href: s.codeUrl, target: "_blank", rel: "noreferrer" }, s.codeUrl), " and enter the code"), el("p", { class: "code" }, s.code)] : []),
      ...(busy && !s.code && s.log.length ? [el("p", { class: "help" }, s.log[s.log.length - 1])] : []),
      ...(s.error ? [el("p", { class: "error", role: "alert" }, s.error)] : []),
      ...(s.summary ? [el("p", { class: "ok", role: "status" }, "Read " + s.summary + ".")] : []));
  }
  clearTimeout(timer);
  if (running) timer = setTimeout(async () => {
    try { state = await api("state"); renderSources(); renderFinish(); renderAuto(); } catch { /* shown by api */ }
  }, 1000);
}

for (const form of document.querySelectorAll("form[data-source]")) {
  const name = form.dataset.source;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const req = {};
    for (const i of form.elements) if (i.name && i.type !== "file") req[i.name] = i.type === "checkbox" ? i.checked : i.value;
    try {
      const file = form.elements.file && form.elements.file.files[0];
      // Export-DhcpServer writes UTF-8 or UTF-16 with a byte order mark.
      if (file) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        const enc = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : "utf-8";
        req.xml = new TextDecoder(enc).decode(bytes).replace(/^(<\?xml[^>]*?)\s+encoding=["'][^"']*["']/i, "$1");
      }
      render(await api("run/" + name, send("POST", req)));
      if (form.elements.password) form.elements.password.value = "";
    } catch (e) { form.querySelector(".result").replaceChildren(el("p", { class: "error", role: "alert" }, e.message)); }
  });
  form.querySelector(".stop").addEventListener("click", async () => {
    try { render(await api("run/" + name, { method: "DELETE" })); } catch { /* shown by api */ }
  });
}

$("previous-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("previous-error").textContent = "";
  try {
    render(await api("previous", { method: "POST", body: $("previous-file").files[0], headers: { "X-Passphrase": encodeURIComponent($("previous-pass").value) } }));
    $("previous-pass").value = "";
    $("company").value ||= state.company;
  } catch (e) { $("previous-error").textContent = e.message; }
});

// Documents
// One change at a time, so that an older answer never replaces a newer one.
let queue = Promise.resolve();
function change(path, options) {
  const next = queue.then(() => changeNow(path, options));
  queue = next;
  return next;
}
async function changeNow(path, options) {
  $("documents-error").textContent = "";
  try { render(await api(path, options)); return true; } catch (e) { $("documents-error").textContent = e.message; $("documents-error").scrollIntoView({ block: "center" }); return false; }
}

async function addFiles(kind, files) {
  for (const f of files) {
    if (!await change("documents?" + new URLSearchParams({ kind, name: f.name }), { method: "POST", body: f })) return;
  }
}

const isText = (d) => /\.txt$/i.test(d.name);
const size = (n) => n < 1024 ? n + " B" : n < 1048576 ? Math.round(n / 1024) + " kB" : (n / 1048576).toFixed(1) + " MB";

function docRow(d) {
  return el("div", { class: "doc" },
    el("div", { class: "name" }, el("a", { href: "api/documents/" + d.id }, d.title), el("div", { class: "help" }, `${d.name}, ${size(d.size)}, ${new Date(d.updated).toLocaleDateString()}`)),
    el("label", { class: "check" }, el("input", { type: "checkbox", checked: d.publish, onchange: (ev) => change("documents/" + d.id, send("PUT", { publish: ev.target.checked })) }), "All staff may read it"),
    isText(d) ? el("button", { type: "button", onclick: () => edit(d) }, "Edit") : null,
    el("button", { type: "button", "aria-label": "Remove " + d.title, onclick: (ev) => {
      if (ev.target.dataset.sure) change("documents/" + d.id, { method: "DELETE" });
      else { ev.target.dataset.sure = "1"; ev.target.textContent = "Remove for good?"; }
    } }, "Remove"));
}

// One file input for all kinds, outside what is redrawn.
let fileKind;
$("add-file").addEventListener("change", (ev) => {
  const files = [...ev.target.files];
  ev.target.value = "";
  addFiles(fileKind, files);
});

function kindCard(k) {
  const docs = state.documents.filter((d) => d.kind === k.id);
  const card = el("div", { class: "card kind" + (docs.length ? " has" : "") },
    el("h3", {}, k.title), el("p", { class: "help" }, k.help + (k.forStaff ? " Usually good for all staff to read." : "")),
    ...docs.map(docRow),
    el("div", { class: "buttons" },
      el("button", { type: "button", "aria-label": "Add a file: " + k.title, onclick: () => { fileKind = k.id; $("add-file").click(); } }, "Add a file"),
      el("button", { type: "button", "aria-label": "Write it here: " + k.title, onclick: () => edit(null, k) }, "Write it here")));
  card.addEventListener("dragover", (ev) => { ev.preventDefault(); card.classList.add("drop"); });
  card.addEventListener("dragleave", () => card.classList.remove("drop"));
  card.addEventListener("drop", (ev) => { ev.preventDefault(); card.classList.remove("drop"); addFiles(k.id, [...ev.dataTransfer.files]); });
  return card;
}

let editing = null;
let editorStart = "";
async function edit(doc, kind) {
  editing = { doc, kind };
  $("editor-title").textContent = doc ? doc.title : kind.title;
  $("editor-error").textContent = "";
  let text = kind ? kind.template || "" : "";
  if (doc) {
    const r = await fetch("api/documents/" + doc.id);
    if (!r.ok) return;
    text = await r.text();
  }
  $("editor-text").value = editorStart = text;
  $("editor").showModal();
}
$("editor-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const text = $("editor-text").value;
  const { doc, kind } = editing;
  try {
    if (!doc && text === editorStart) throw new Error("Fill in the document first.");
    render(doc ? await api("documents/" + doc.id, send("PUT", { text }))
      : await api("documents?" + new URLSearchParams({ kind: kind.id, title: kind.title, name: kind.title + ".txt" }), { method: "POST", body: text }));
    $("editor").close();
  } catch (e) { $("editor-error").textContent = e.message; }
});
function closeEditor(ev) {
  if ($("editor-text").value !== editorStart && !$("editor-cancel").dataset.sure) {
    ev.preventDefault();
    $("editor-cancel").dataset.sure = "1";
    $("editor-cancel").textContent = "Discard the changes?";
    return;
  }
  $("editor").close();
}
$("editor-cancel").addEventListener("click", closeEditor);
$("editor").addEventListener("cancel", closeEditor);
$("editor").addEventListener("close", () => { delete $("editor-cancel").dataset.sure; $("editor-cancel").textContent = "Cancel"; });

function renderDocuments() {
  $("kinds").replaceChildren(...state.kinds.map(kindCard));
  const asked = state.kinds.filter((k) => k.id !== "other");
  const have = asked.filter((k) => state.documents.some((d) => d.kind === k.id)).length;
  $("progress").textContent = `You have ${have} of ${asked.length} kinds. Take what you have; you can add more next time.`;
}

// Save
function renderFinish() {
  const rows = [["Users", state.users], ["Groups", state.groups], ["Computers", state.computers], ["DNS zones", state.zones], ["DHCP ranges", state.scopes],
    ["Documents", state.documents.length + (state.documents.length ? `, ${state.documents.filter((d) => d.publish).length} for all staff` : "")]];
  $("overview").replaceChildren(...rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, String(v))]));
  $("warnings").replaceChildren(...(state.warnings.length
    ? [el("details", {}, el("summary", {}, `${state.warnings.length} things to check`), el("ul", {}, ...state.warnings.map((w) => el("li", {}, w))))] : []));
  $("checklist").replaceChildren(...state.checklist.map((c) => el("li", {}, c)));
  $("saved").hidden = !state.saved || state.unsaved;
  $("saved-file").textContent = state.saved || "";
}
$("plain").addEventListener("change", () => { $("pass-row").hidden = $("plain").checked; });

async function save(overwrite) {
  $("save-error").textContent = "";
  $("overwrite").hidden = true;
  const plain = $("plain").checked;
  if (!plain && $("pass").value !== $("pass2").value) { $("save-error").textContent = "The passphrases differ."; return; }
  $("save").disabled = true;
  try {
    render(await api("save", send("POST", { folder: $("folder").value, fileName: $("file-name").value, company: $("company").value, passphrase: $("pass").value, plain, overwrite })));
    $("saved").scrollIntoView({ block: "center" });
  } catch (e) {
    $("save-error").textContent = e.message;
    $("overwrite").hidden = !/already exists$/.test(e.message);
  }
  $("save").disabled = false;
}
$("save-form").addEventListener("submit", (ev) => { ev.preventDefault(); save(false); });
$("overwrite").addEventListener("click", () => save(true));
$("quit").addEventListener("click", async () => {
  await api("quit", { method: "POST" }).catch(() => {});
  $("quit").replaceWith(el("p", { class: "ok" }, "The guide is closed. You can close this page."));
});
window.addEventListener("beforeunload", (ev) => { if (state && state.unsaved) ev.preventDefault(); });

// Automatic collection
const places = { ad: "Active Directory", entra: "Microsoft 365", dhcp: "DHCP", dns: "DNS", usb: "USB sticks", folder: "Folder", s3: "S3 bucket", intake: "EmergencyCompany installation" };
const boxes = ["ad", "entra", "dhcp", "dns", "usb", "s3", "intake", "folder"];
function showSubs() { for (const s of document.querySelectorAll("[data-for]")) s.hidden = !$(s.dataset.for).checked; }
for (const b of boxes) $("a-" + b).addEventListener("change", showSubs);

function renderAuto() {
  const a = state.auto;
  $("auto-admin").hidden = a.allowed;
  $("auto-fields").disabled = !a.allowed || a.running;
  $("auto-on").textContent = a.on ? "Save and run now" : "Turn on and run now";
  $("a-pass-label").textContent = a.on ? "New passphrase, or empty to keep it" : "Passphrase, at least 12 characters";
  $("auto-status").hidden = !a.on;
  $("auto-run").disabled = $("auto-off").disabled = a.running;
  const st = a.status;
  const line = ([k, r]) => el("li", { class: r.error ? "error" : "" }, places[k] + ": " + (r.error ? r.error + (r.lastOk ? ` (worked last ${new Date(r.lastOk).toLocaleString()})` : "") : "done" + (r.detail ? ", " + r.detail : "")));
  $("auto-result").replaceChildren(...(a.running ? [el("p", { role: "status" }, "Running …")]
    : st.started ? [el("p", { role: "status" }, `${new Date(st.started).toLocaleString()}, ${st.package || "no package"}`), el("ul", {}, ...[...Object.entries(st.sources || {}), ...Object.entries(st.targets || {})].map(line))]
      : [el("p", {}, "It has not run yet.")]));
}

// The form is filled in once, from what is set up or else from step 2.
function fillAuto() {
  const c = state.auto.config, t = c.targets || {};
  const set = (box, on, values = {}) => { $("a-" + box).checked = !!on; for (const [k, v] of Object.entries(values)) $("a-" + box + "-" + k).value = v || ""; };
  set("ad", c.ad, c.ad && { server: c.ad.server, user: c.ad.user, password: c.ad.password });
  set("entra", c.entra, c.entra && { tenant: c.entra.tenant, client: c.entra.clientId, secret: c.entra.secret });
  set("dhcp", c.dhcp, c.dhcp && { server: c.dhcp.server });
  set("dns", c.dns, c.dns && { zones: c.dns.zones.join("\n") });
  set("usb", t.usb);
  set("folder", t.folder, { path: t.folder });
  set("s3", t.s3, t.s3 && { endpoint: t.s3.endpoint, region: t.s3.region, bucket: t.s3.bucket, prefix: t.s3.prefix, access: t.s3.accessKey, secret: t.s3.secretKey });
  set("intake", t.intake, { code: t.intake });
  if (c.time) $("a-time").value = c.time;
  showSubs();
}

async function auto(path, options) {
  $("auto-error").textContent = "";
  try { render(await api("auto" + path, options)); return true; } catch (e) { $("auto-error").textContent = e.message; return false; }
}
$("auto-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if ($("a-pass").value !== $("a-pass2").value) { $("auto-error").textContent = "The passphrases differ."; return; }
  const v = (id) => $("a-" + id).value.trim();
  const on = (id, x) => $("a-" + id).checked ? x() : undefined;
  const ad = document.querySelector("form[data-source=ad]").elements;
  const config = {
    company: $("company").value.trim(), time: v("time"),
    ad: on("ad", () => ({ server: v("ad-server"), user: v("ad-user"), password: $("a-ad-password").value, tls: ad.tls.value, insecure: ad.insecure.checked })),
    entra: on("entra", () => ({ tenant: v("entra-tenant"), clientId: v("entra-client"), secret: v("entra-secret") })),
    dhcp: on("dhcp", () => ({ server: v("dhcp-server") })),
    dns: on("dns", () => ({ zones: v("dns-zones").split(/\s+/).filter(Boolean) })),
    targets: { usb: $("a-usb").checked, folder: on("folder", () => v("folder-path")), intake: on("intake", () => v("intake-code")),
      s3: on("s3", () => ({ endpoint: v("s3-endpoint"), region: v("s3-region"), bucket: v("s3-bucket"), prefix: v("s3-prefix"), accessKey: v("s3-access"), secretKey: v("s3-secret") })) },
  };
  if (await auto("", send("PUT", { config, passphrase: $("a-pass").value }))) {
    $("a-pass").value = $("a-pass2").value = "";
    fillAuto();
    $("auto-status").scrollIntoView({ block: "center" });
  }
});
$("auto-run").addEventListener("click", () => auto("/run", { method: "POST" }));
$("auto-off").addEventListener("click", async () => {
  const b = $("auto-off");
  if (!b.dataset.sure) { b.dataset.sure = "1"; b.textContent = "Turn off for good?"; return; }
  delete b.dataset.sure; b.textContent = "Turn off and remove from this computer";
  if (await auto("", { method: "DELETE" })) fillAuto();
});

function render(s) {
  state = s;
  renderSources(); renderDocuments(); renderFinish(); renderAuto();
  $("previous-ok").textContent = s.previous ? `The package from ${s.previous} is open with ${s.documents.length} documents. Read users and network again in the next step to update them.` : "";
}

(async () => {
  try {
    render(await api("state"));
    for (const e of document.querySelectorAll(".windows")) e.hidden = !state.windows;
    if (state.auto.on) {
      const c = state.auto.config.ad, ad = document.querySelector("form[data-source=ad]").elements;
      if (c) { ad.tls.value = c.tls || "ldaps"; ad.insecure.checked = !!c.insecure; }
    }
    fillAuto();
    $("folder").value = state.folder;
    $("file-name").value = state.fileName;
    $("company").value = state.company;
    show("start");
  } catch { /* shown by api */ }
})();
