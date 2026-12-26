// Writing an email. It is saved as a draft while it is written, and what is
// sent is the saved draft.
import { $, el, button, call, size, shown, written, toast, ask, SignedOut } from "./dom.js";

const maxFiles = 25 * 2 ** 20;
const form = $("#write form");
const f = form.elements;

let boxes = [];
let sent = () => {}; // called when the drafts or sent emails have changed
let viewed = () => {};
let book = null; // the address book
let mail = null; // what is being written: { account, id, files, inReplyTo, references, answers, changed }
let timer;
let saving = Promise.resolve();

export const setup = (b, changed) => { boxes = b; sent = changed; };
export const onview = (fn) => { viewed = fn; };
export const visible = () => !$("#write").hidden;
export const dirty = () => !!mail && mail.changed > mail.saved;

const box = (account) => boxes.find((b) => b.account === account) || boxes[0];
const mine = (a) => boxes.some((b) => [b.address, b.mailbox].some((x) => x.toLowerCase() === a.email.toLowerCase()));
const signed = (account) => (box(account).signature ? "\n\n-- \n" + box(account).signature : "");
const status = (text) => { $("#saved").textContent = text; };
const problem = (text) => { $("#write-error").textContent = text; };

async function start(account, { to = "", cc = "", bcc = "", subject = "", text = "", files = [], ...rest }, changed) {
  if (!(await leave())) return;
  account = box(account).account;
  mail = { account, id: "", inReplyTo: [], references: [], answers: null, changed: changed ? 1 : 0, saved: 0, ...rest, files: files.map((x) => ({ done: x, name: x.name, size: x.size })) };
  f.from.replaceChildren(...boxes.map((b) => el("option", { value: b.account }, `${b.name} <${b.address}>`)));
  f.from.value = account;
  $("#from").hidden = boxes.length < 2;
  Object.entries({ to, cc, bcc, subject, text }).forEach(([k, v]) => { f[k].value = v; });
  $("#write").classList.toggle("copies", !!(cc || bcc));
  problem("");
  status("");
  renderFiles();
  $("#write").hidden = false;
  viewed(true);
  const field = to ? f.text : f.to;
  field.focus();
  if (to) f.text.setSelectionRange(0, 0);
  f.text.scrollTop = 0;
  if (changed) later();
  call("GET", "/api/people", { account, sent: box(account).folders.find((x) => x.role === "sent")?.id || "" }).then((b) => { book = b; }, () => {});
}

export const blank = (account) => start(account, { text: signed(account) });

// mailto is a link with an address to write to.
export function mailto(account, link) {
  let u;
  try { u = new URL("mailto:" + link); } catch { return blank(account); }
  let to = u.pathname;
  try { to = decodeURIComponent(to); } catch { /* as it is */ }
  const q = (k) => u.searchParams.get(k) || "";
  return start(account, { to, cc: q("cc"), subject: q("subject"), text: q("body") + signed(account) });
}

const full = new Intl.DateTimeFormat(undefined, { dateStyle: "long", timeStyle: "short" });
const prefixed = (prefix, subject) => (new RegExp(`^${prefix}:`, "i").test(subject || "") ? subject : `${prefix}: ${subject || ""}`);
const list = (as) => as.map(written).join(", ");

export function reply(account, m, all) {
  const own = (m.from || []).some(mine);
  let to = own ? m.to || [] : m.replyTo?.length ? m.replyTo : m.from || [];
  let cc = [];
  if (all) {
    const others = (as) => (as || []).filter((a) => !mine(a) && !to.some((t) => t.email.toLowerCase() === a.email.toLowerCase()));
    if (!own) to = [...to, ...others(m.to)];
    cc = others(m.cc);
  }
  const quote = m.text.trimEnd().split("\n").map((l) => (l.startsWith(">") ? ">" + l : "> " + l).trimEnd()).join("\n");
  return start(account, { to: list(to), cc: list(cc), subject: prefixed("Re", m.subject),
    text: `${signed(account)}\n\nOn ${full.format(new Date(m.sentAt))}, ${(m.from || []).map(shown).join(", ")} wrote:\n${quote}\n`,
    inReplyTo: m.messageId || [], references: [...(m.references || m.inReplyTo || []), ...(m.messageId || [])], answers: { account, id: m.id, forward: false } });
}

export function forward(account, m) {
  const head = [["From", m.from], ["To", m.to], ["Cc", m.cc]].filter(([, as]) => as?.length).map(([k, as]) => `${k}: ${list(as)}\n`).join("");
  return start(account, { subject: prefixed("Fwd", m.subject), files: m.files, references: m.messageId || [], answers: { account, id: m.id, forward: true },
    text: `${signed(account)}\n\n---- Forwarded email ----\n${head}Date: ${full.format(new Date(m.sentAt))}\nSubject: ${m.subject || ""}\n\n${m.text}\n` });
}

export function draft(account, m) {
  if (mail && visible() && mail.id === m.id) return;
  return start(account, { id: m.id, to: list(m.to || []), cc: list(m.cc || []), bcc: list(m.bcc || []), subject: m.subject || "", text: m.text, files: m.files,
    inReplyTo: m.inReplyTo || [], references: m.references || [] });
}

// ---- saving and sending ----

function touched() {
  mail.changed++;
  status("");
  later();
}
function later() {
  clearTimeout(timer);
  timer = setTimeout(() => { save().catch((e) => status("Not saved yet: " + e.message)); }, 3000);
}
form.oninput = (e) => { if (e.target.name) touched(); };

const waiting = () => mail.files.some((x) => !x.done);

// save saves the draft, one time after the other.
export function save() {
  clearTimeout(timer);
  const m = mail;
  const next = saving.catch(() => {}).then(async () => {
    if (m !== mail || m.saved >= m.changed && m.id) return;
    const version = m.changed, files = m.files.filter((x) => x.done), account = f.from.value;
    status("Saving…");
    const old = { account: m.account, id: m.id };
    const s = await call("POST", "/api/drafts", null, { account, id: account === m.account ? m.id : "", to: f.to.value, cc: f.cc.value, bcc: f.bcc.value,
      subject: f.subject.value, text: f.text.value, files: files.map((x) => x.done), inReplyTo: m.inReplyTo, references: m.references });
    m.account = account;
    m.id = s.id;
    m.saved = version;
    files.forEach((x, i) => { x.done = s.files[i]; });
    if (old.id && old.account !== account) await call("POST", "/api/change", null, { account: old.account, ids: [old.id], destroy: true }).catch(() => {});
    if (m === mail) status("Saved in Drafts");
  });
  saving = next;
  return next;
}

form.onsubmit = async (e) => {
  e.preventDefault();
  if (!f.to.value.trim() && !f.cc.value.trim() && !f.bcc.value.trim()) { problem("Write who the email is to."); f.to.focus(); return; }
  if (waiting()) { problem(mail.files.some((x) => x.error) ? "A file could not be added. Remove it or try again." : "The files are still being uploaded."); return; }
  if (!f.subject.value.trim() && !mail.noSubject) { mail.noSubject = true; problem("The email has no subject. Press Send again to send it anyway."); f.subject.focus(); return; }
  problem("");
  const m = mail;
  busy(true);
  try {
    await save();
    // Something was written while it was saved.
    if (m.saved < m.changed) await save();
    status("Sending…");
    await call("POST", "/api/send", null, { account: m.account, id: m.id, answers: m.answers });
    end();
    toast("The email is sent.");
    sent();
  } catch (x) {
    status("");
    fail(x);
  }
  busy(false);
};

function busy(on) {
  $("#send").disabled = on;
  for (const x of [f.to, f.cc, f.bcc, f.subject, f.text]) x.readOnly = on;
  f.from.disabled = $("#attach").disabled = $("#discard").disabled = $("#close").disabled = on;
}

function fail(x) {
  if (!(x instanceof SignedOut)) { problem(x.message); return; }
  $("#write-error").replaceChildren("You have been signed out. ", el("a", { href: "/login", target: "_blank", rel: "noopener" }, "Sign in in a new tab"), ", then go on here.");
}

function end() {
  clearTimeout(timer);
  mail = null;
  $("#write").hidden = true;
  viewed(false);
}

// leave saves what is being written before something else is shown. It gives
// false when it could not be saved.
async function leave() {
  if (!mail) return true;
  if (dirty() || waiting()) {
    if (waiting()) { problem("Wait until the files are uploaded, or remove them."); $("#write").hidden = false; viewed(true); return false; }
    try { await save(); } catch (x) { $("#write").hidden = false; viewed(true); fail(x); return false; }
    sent();
  }
  clearTimeout(timer);
  mail = null;
  return true;
}

// hide closes it for another email. What is written is saved first.
export async function hide() {
  if (!mail || !visible()) return;
  const m = mail;
  if (await leave() && m) { $("#write").hidden = true; $("#read").hidden = false; }
}

$("#close").onclick = async () => { if (await leave()) end(); };
$("#discard").onclick = () => ask({ title: "Delete the draft?", text: "What you have written is deleted for good.", ok: "Delete" }, async () => {
  const m = mail;
  clearTimeout(timer);
  await saving.catch(() => {});
  if (m.id) await call("POST", "/api/change", null, { account: m.account, ids: [m.id], destroy: true });
  end();
  sent();
});
addEventListener("beforeunload", (e) => { if (dirty()) e.preventDefault(); });
$("#show-cc").onclick = () => { $("#write").classList.add("copies"); f.cc.focus(); };

// ---- files ----

function renderFiles() {
  $("#uploads").replaceChildren(...mail.files.map((x) => {
    const m = mail;
    const bar = x.done || x.error ? null : el("progress", { max: 1, value: x.part || 0 });
    x.bar = bar;
    return el("li", {}, el("span", {}, x.name, " ", el("small", { className: x.error ? "err" : "" }, x.error || size(x.size))), bar,
      button("×", "Remove " + x.name, () => { x.request?.abort(); m.files = m.files.filter((o) => o !== x); renderFiles(); touched(); }));
  }));
}

function upload(m, x, file) {
  const r = x.request = new XMLHttpRequest();
  r.open("POST", "/api/files?" + new URLSearchParams({ account: m.account, name: file.name, type: file.type }));
  r.setRequestHeader("X-Requested-With", "webmail");
  r.setRequestHeader("Content-Type", "application/octet-stream");
  r.upload.onprogress = (e) => { x.part = e.loaded / e.total; if (x.bar) x.bar.value = x.part; };
  const finish = () => { if (m === mail && m.files.includes(x)) { renderFiles(); if (x.done) touched(); } };
  r.onerror = () => { x.error = "Not added: the connection was lost"; finish(); };
  r.onload = () => {
    let j = {};
    try { j = JSON.parse(r.responseText); } catch { /* not from the webmail */ }
    if (r.status === 201) x.done = j;
    else x.error = "Not added: " + (j.error || "the webmail answered " + r.status);
    finish();
  };
  r.send(file);
}

function add(files) {
  for (const file of files) {
    const x = { name: file.name, size: file.size };
    if (mail.files.reduce((n, o) => n + (o.error ? 0 : o.size), 0) + file.size > maxFiles) x.error = "Not added: an email can have 25 MB of files. Put larger ones on the file server.";
    else upload(mail, x, file);
    mail.files.push(x);
  }
  renderFiles();
}
$("#attach").onclick = () => $("#choose").click();
$("#choose").onchange = (e) => { add(e.target.files); e.target.value = ""; };
const dropped = (e) => e.dataTransfer?.types.includes("Files") && mail;
$("#write").ondragover = (e) => { if (dropped(e)) { e.preventDefault(); $("#write").classList.add("drop"); } };
$("#write").ondragleave = () => $("#write").classList.remove("drop");
$("#write").ondrop = (e) => { if (dropped(e)) { e.preventDefault(); $("#write").classList.remove("drop"); add(e.dataTransfer.files); } };
f.text.onpaste = (e) => { if (e.clipboardData.files.length && !e.clipboardData.types.includes("text/plain")) { e.preventDefault(); add(e.clipboardData.files); } };

// ---- addresses ----

// complete suggests people while an address is written.
function complete(input) {
  const menu = el("div", { className: "suggest", id: "suggest-" + input.name, hidden: true });
  menu.setAttribute("role", "listbox");
  input.closest("label").append(menu);
  input.setAttribute("role", "combobox");
  input.setAttribute("aria-controls", menu.id);
  input.setAttribute("aria-autocomplete", "list");
  let hits = [], chosen = 0;

  // The address being written is after the last comma that is not in quotes.
  const begin = () => {
    let quoted = false, at = 0;
    for (let i = 0; i < input.selectionStart; i++) {
      if (input.value[i] === '"') quoted = !quoted;
      else if (!quoted && /[,;]/.test(input.value[i])) at = i + 1;
    }
    return at;
  };
  const render = () => {
    menu.hidden = !hits.length;
    input.setAttribute("aria-expanded", String(!!hits.length));
    menu.replaceChildren(...hits.map((a, i) => {
      const d = el("div", { id: menu.id + i, onmousedown: (e) => { e.preventDefault(); pick(a); } }, a.name ? el("b", {}, a.name) : null, " ", a.email, a.title ? el("small", {}, " · " + a.title) : null);
      d.setAttribute("role", "option");
      d.setAttribute("aria-selected", String(i === chosen));
      return d;
    }));
    if (hits.length) { input.setAttribute("aria-activedescendant", menu.id + chosen); menu.children[chosen].scrollIntoView({ block: "nearest" }); } else input.removeAttribute("aria-activedescendant");
  };
  const pick = (a) => {
    const start = begin(), rest = input.value.slice(input.selectionStart).replace(/^[^,;]*[,;]?\s*/, "");
    const before = input.value.slice(0, start).trimEnd() + (start ? " " : "") + written(a) + ", ";
    input.value = before + rest;
    input.setSelectionRange(before.length, before.length);
    hits = [];
    render();
    touched();
  };
  input.addEventListener("input", () => {
    const words = input.value.slice(begin(), input.selectionStart).toLowerCase().split(/\s+/).filter(Boolean);
    const has = (a) => { const parts = (a.name + " " + a.email).toLowerCase().split(/[\s@.<-]+/).concat(a.email.toLowerCase()); return words.every((w) => parts.some((p) => p.startsWith(w))); };
    hits = words.length && book ? book.filter(has).slice(0, 8) : [];
    chosen = 0;
    render();
  });
  input.addEventListener("keydown", (e) => {
    if (!hits.length) { if (e.key === "Enter") e.preventDefault(); return; }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") chosen = (chosen + (e.key === "ArrowDown" ? 1 : hits.length - 1)) % hits.length;
    else if (e.key === "Enter" || e.key === "Tab") { e.preventDefault(); pick(hits[chosen]); return; } else if (e.key === "Escape") hits = [];
    else return;
    e.preventDefault();
    render();
  });
  input.addEventListener("blur", () => { hits = []; render(); });
}
[f.to, f.cc, f.bcc].forEach(complete);
f.subject.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); f.text.focus(); } });
