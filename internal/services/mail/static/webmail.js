// The webmail: folders, the list of emails, and the open email.
import { $, el, button, call, size, shown, written, toast, ask, SignedOut } from "./dom.js";
import * as compose from "./compose.js";

let boxes = []; // the person's mailboxes, the own one first
let at = { account: "", folder: "", id: "" }; // what is open, as in the address
let emails = []; // the list
let total = 0;
let search = "";
let message = null; // the open email
let asked = 0; // counts the lists asked for, so that a late answer is not shown
const chosen = new Set();

const roles = { inbox: "Inbox", drafts: "Drafts", sent: "Sent", junk: "Junk", trash: "Deleted" };
const order = Object.keys(roles);

const box = (account = at.account) => boxes.find((b) => b.account === account);
const folder = (id = at.folder, b = box()) => b?.folders.find((f) => f.id === id);
const byRole = (role, b = box()) => b?.folders.find((f) => f.role === role);
const title = (f) => roles[f.role] || f.name;
const href = (...parts) => "#/" + parts.map(encodeURIComponent).join("/");

function failed(e) {
  if (e instanceof SignedOut) {
    // What is being written must not be lost.
    if (compose.dirty()) toast("You have been signed out. Open the webmail in another tab and sign in, then go on here.");
    else location.href = "/login";
  } else toast(e.message);
}
// run is for what a click does.
const run = (fn) => async (...a) => { try { await fn(...a); } catch (e) { failed(e); } };

// ---- folders ----

// tree gives the folders in order, each with how deep it is.
function tree(b) {
  const out = [];
  const place = (f) => (order.indexOf(f.role) + 1 || order.length + 1);
  const add = (parent, depth) => {
    b.folders.filter((f) => (f.parentId || "") === parent)
      .sort((x, y) => place(x) - place(y) || title(x).localeCompare(title(y)))
      .forEach((f) => { out.push([f, depth]); add(f.id, depth + 1); });
  };
  add("", 0);
  return out;
}

function folderItem(b, f, depth) {
  const a = el("a", { href: href(b.account, f.id), title: title(f) }, el("span", {}, title(f)));
  a.style.paddingLeft = 0.5 + depth + "rem";
  // The number is what is left to do: for drafts all of them.
  const n = f.role === "drafts" ? f.totalEmails : ["sent", "trash"].includes(f.role) ? 0 : f.unreadEmails;
  if (n) a.append(el("b", { className: "count", title: n + (f.role === "drafts" ? " drafts" : " unread") }, n > 999 ? "999+" : n));
  if (b.account === at.account && f.id === at.folder && !search) a.setAttribute("aria-current", "page");
  const li = el("li", {}, a, f.role ? null : button("⋯", "Change the folder " + f.name, () => changeFolder(b, f)));
  li.ondragover = (e) => { if (e.dataTransfer.types.includes("text/x-emails") && b.account === at.account) { e.preventDefault(); li.classList.add("drop"); } };
  li.ondragleave = () => li.classList.remove("drop");
  li.ondrop = run((e) => { e.preventDefault(); li.classList.remove("drop"); return move(JSON.parse(e.dataTransfer.getData("text/x-emails")), f); });
  return li;
}

const unfolded = new Set(); // the groups' mailboxes whose folders are shown

function renderFolders() {
  const focused = document.activeElement?.closest("#folders a")?.hash;
  $("#folders").replaceChildren(...boxes.map((b) => {
    const plus = button("+", "New folder in " + (b.shared ? b.name : "my mailbox"), () => newFolder(b));
    const list = el("ul", {}, ...tree(b).map(([f, depth]) => folderItem(b, f, depth)));
    if (!b.shared) return el("section", {}, el("h3", {}, "My mailbox", plus), list);
    // A group's folders are folded away until they are wanted.
    const open = unfolded.has(b.account) || b.account === at.account, n = byRole("inbox", b)?.unreadEmails;
    const d = el("details", { open }, el("summary", {}, el("span", {}, b.name), n ? el("b", { className: "count", title: n + " unread" }, n) : null), list, plus);
    d.ontoggle = () => { d.open ? unfolded.add(b.account) : unfolded.delete(b.account); };
    return d;
  }));
  if (focused) [...document.querySelectorAll("#folders a")].find((a) => a.hash === focused)?.focus();
  const n = byRole("inbox", boxes[0])?.unreadEmails;
  document.title = (n ? `(${n}) ` : "") + (folder() ? title(folder()) : "Email");
}

const newFolder = (b) => ask({ title: "New folder", ok: "Create", name: "" }, async (name) => {
  const f = await call("POST", "/api/folders", null, { account: b.account, name });
  await refresh();
  location.hash = href(b.account, f.id);
});

function changeFolder(b, f) {
  ask({ title: "Rename the folder", ok: "Rename", name: f.name }, async (name) => {
    await call("PUT", "/api/folders", null, { account: b.account, id: f.id, name });
    await refresh();
  });
  const remove = el("button", { type: "button", className: "ghost" }, "Delete the folder");
  $("#ask .buttons").prepend(remove);
  $("#ask").addEventListener("close", () => remove.remove(), { once: true });
  remove.onclick = async () => {
    try {
      await call("DELETE", "/api/folders", { account: b.account, id: f.id });
      $("#ask").close();
      await refresh();
      location.hash = href(b.account, byRole("inbox", b).id);
    } catch (e) { $("#ask .err").textContent = e.message; }
  };
}

// moves fills a menu with the folders that emails can be moved to.
function moves(select, from) {
  select.replaceChildren(el("option", { value: "" }, "Move to…"), ...tree(box()).filter(([f]) => f.id !== from && !["drafts", "sent"].includes(f.role))
    .map(([f, depth]) => el("option", { value: f.id }, "\u00a0\u00a0".repeat(depth) + title(f))));
}

// refresh asks whether anything has changed.
async function refresh() {
  const before = box()?.state;
  const s = await call("GET", "/api/state");
  boxes = s.boxes;
  $("#me").textContent = s.name;
  $("#me").title = boxes[0].address;
  renderFolders();
  compose.setup(boxes, () => refresh().catch(failed));
  if (before !== undefined && box() && box().state !== before) await load();
}

// ---- the list ----

const today = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
const thisYear = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short" });
const older = new Intl.DateTimeFormat(undefined, { dateStyle: "short" });
const full = new Intl.DateTimeFormat(undefined, { dateStyle: "full", timeStyle: "short" });

function when(s) {
  const d = new Date(s), now = new Date();
  if (d.toDateString() === now.toDateString()) return today.format(d);
  return (d.getFullYear() === now.getFullYear() ? thisYear : older).format(d);
}

function question(after) {
  const q = new URLSearchParams({ account: at.account });
  if (search) {
    // In junk and trash only when one of them is open.
    if (["junk", "trash"].includes(folder()?.role)) q.set("folder", at.folder);
    else for (const r of ["junk", "trash"]) if (byRole(r)) q.append("without", byRole(r).id);
    q.set("search", search);
  } else q.set("folder", at.folder);
  if ($("#only").value) q.set("only", $("#only").value);
  if (after) q.set("after", after);
  return q;
}

// load gets the list again, and keeps the earlier emails that have been shown.
async function load() {
  const n = ++asked;
  const l = await call("GET", "/api/messages", question());
  if (n !== asked) return;
  const last = l.emails.length ? emails.findIndex((e) => e.id === l.emails.at(-1).id) : -1;
  const fresh = new Set(l.emails.map((e) => e.id));
  emails = last < 0 ? l.emails : [...l.emails, ...emails.slice(last + 1).filter((e) => !fresh.has(e.id))];
  total = l.total;
  for (const id of chosen) if (!emails.some((e) => e.id === id)) chosen.delete(id);
  renderList();
}

async function more() {
  const n = ++asked;
  const l = await call("GET", "/api/messages", question(emails.at(-1).id));
  if (n !== asked) return;
  const known = new Set(emails.map((e) => e.id));
  emails.push(...l.emails.filter((e) => !known.has(e.id)));
  total = l.emails.length ? l.total : emails.length;
  renderList();
}

// outgoing are the folders where the receiver is more of interest than the sender.
const outgoing = (e) => !!e.keywords.$draft || Object.keys(e.mailboxIds).some((id) => ["sent", "drafts"].includes(folder(id)?.role));

function row(e) {
  const out = outgoing(e);
  const who = (out ? e.to : e.from) || [];
  const check = el("input", { type: "checkbox", checked: chosen.has(e.id), onchange: () => { check.checked ? chosen.add(e.id) : chosen.delete(e.id); renderBar(); } });
  check.setAttribute("aria-label", "Choose " + (e.subject || "the email"));
  const marks = [e.keywords.$flagged && "⚑", e.keywords.$answered && "↩", e.keywords.$forwarded && "↪", e.hasAttachment && "📎"].filter(Boolean).join(" ");
  const where = search ? Object.keys(e.mailboxIds).map((id) => folder(id)).filter(Boolean).map(title).join(", ") + " · " : "";
  const a = el("a", { href: href(at.account, at.folder, e.id), className: e.keywords.$seen ? "" : "unread", draggable: true },
    el("span", { className: "who" }, (out ? "To: " : "") + (who.map(shown).join(", ") || (out ? "nobody yet" : "unknown sender"))),
    el("time", { dateTime: e.receivedAt, title: full.format(new Date(e.receivedAt)) }, when(e.receivedAt)),
    el("span", { className: "subject" }, e.subject || "(no subject)"), el("span", { className: "marks" }, marks),
    el("small", {}, where + (e.preview || "")));
  if (e.id === at.id) a.setAttribute("aria-current", "true");
  a.ondragstart = (d) => d.dataTransfer.setData("text/x-emails", JSON.stringify(chosen.has(e.id) ? [...chosen] : [e.id]));
  return el("li", {}, el("label", {}, check), a);
}

function renderList() {
  const l = $("#emails");
  const focused = document.activeElement?.closest("#emails a")?.hash;
  l.replaceChildren(...emails.map(row));
  if (focused) [...l.querySelectorAll("a")].find((a) => a.hash === focused)?.focus();
  if (!emails.length) l.append(el("li", { className: "empty" }, search ? "Nothing was found." : $("#only").value ? "There are none." : "The folder is empty."));
  $("#more").hidden = emails.length >= total || !emails.length;
  $("#list h2").textContent = search ? "Found" : folder() ? title(folder()) + (box().shared ? " – " + box().name : "") : "";
  renderBar();
}

function renderBar() {
  $("#all").checked = !!chosen.size && chosen.size === emails.length;
  $("#all").indeterminate = !!chosen.size && chosen.size < emails.length;
  $("#bulk").hidden = !chosen.size;
  $("#count").textContent = chosen.size ? chosen.size + " chosen" : total === 1 ? "1 email" : total.toLocaleString() + " emails";
  $("#empty").hidden = !!chosen.size || !total || !!search || !["trash", "junk"].includes(folder()?.role);
  if (chosen.size) moves($("#bulk select"), search ? "" : at.folder);
}

// ---- changing emails ----

// change does something with emails, 500 at a time as the webmail allows.
async function change(ids, what, account = at.account) {
  for (let i = 0; i < ids.length; i += 500) await call("POST", "/api/change", null, { account, ids: ids.slice(i, i + 500), ...what });
}

function mark(ids, keyword, on) {
  for (const e of [...emails, message]) if (e && ids.includes(e.id)) on ? (e.keywords[keyword] = true) : delete e.keywords[keyword];
  renderList();
  renderTools();
}

async function setSeen(ids, seen) {
  mark(ids, "$seen", seen);
  await change(ids, { seen });
  await refresh();
}

// leave takes emails from the list, and opens the next one if the open one was among them.
function leave(ids) {
  const next = ids.includes(at.id) ? emails.slice(emails.findIndex((e) => e.id === at.id) + 1).find((e) => !ids.includes(e.id)) : null;
  emails = emails.filter((e) => !ids.includes(e.id));
  total = Math.max(0, total - ids.length);
  ids.forEach((id) => chosen.delete(id));
  const small = matchMedia("(max-width:48rem)").matches;
  if (ids.includes(at.id)) location.replace(next && !small ? href(at.account, at.folder, next.id) : href(at.account, at.folder));
  renderList();
}

async function move(ids, to) {
  if (!to || !ids.length) return;
  const account = at.account;
  // Where each of them was, for Undo.
  const from = new Map();
  for (const e of emails) if (ids.includes(e.id)) { const f = Object.keys(e.mailboxIds)[0]; from.set(f, [...(from.get(f) || []), e.id]); }
  const junk = (f) => (f?.role === "junk" ? { junk: true } : {});
  const b = box();
  // Out of the junk folder means that it was not junk, unless it is thrown away.
  const groups = [...from].map(([f, list]) => [f, list, folder(f, b)?.role === "junk" && to.role !== "trash" ? { junk: false } : junk(to)]);
  for (const [, list, extra] of groups) await change(list, { folder: to.id, ...extra }, account);
  if (account === at.account) leave(ids);
  toast((ids.length === 1 ? "Moved to " : ids.length + " emails moved to ") + title(to) + ".", run(async () => {
    for (const [f, list, extra] of groups) await change(list, { folder: f, ...(extra.junk === undefined ? {} : { junk: !extra.junk }) }, account);
    await refresh();
  }));
  await refresh();
}

function remove(ids) {
  const gone = emails.filter((e) => ids.includes(e.id)).every((e) => e.keywords.$draft || Object.keys(e.mailboxIds).some((id) => folder(id)?.role === "trash"));
  if (!gone && byRole("trash")) return move(ids, byRole("trash"));
  ask({ title: ids.length === 1 ? "Delete the email for good?" : `Delete ${ids.length} emails for good?`, text: "It cannot be undone.", ok: "Delete" }, async () => {
    await change(ids, { destroy: true });
    leave(ids);
    await refresh();
  });
}

// ---- the open email ----

function people(list) {
  const out = [];
  (list || []).forEach((a, i) => {
    if (i) out.push(", ");
    out.push(a.name ? el("span", {}, el("b", {}, a.name), " <" + a.email + ">") : a.email);
  });
  return out;
}

const fileHref = (f, show) => "/attachment?" + new URLSearchParams({ account: at.account, blob: f.blob, name: f.name, ...(show ? { show: "" } : {}) });

function renderTools() {
  if (!message) return;
  const a = $("#read article");
  $("[data-do=flag]", a).textContent = message.keywords.$flagged ? "Remove the flag" : "Flag";
  const junk = Object.keys(message.mailboxIds).some((id) => folder(id)?.role === "junk");
  $("[data-do=junk]", a).textContent = junk ? "Not junk" : "Junk";
}

function show(pictures) {
  // A new frame, so that the back button does not go to an earlier email in it.
  const old = $("#read iframe"), f = old.cloneNode();
  f.src = "/body?" + new URLSearchParams({ account: at.account, id: message.id, ...(pictures ? { pictures: "" } : {}) });
  old.replaceWith(f);
}

async function open() {
  const { account, id } = at;
  const m = await call("GET", "/api/message", { account, id });
  if (account !== at.account || id !== at.id) return;
  if (m.keywords.$draft) {
    compose.draft(account, m);
    return;
  }
  message = m;
  const a = $("#read article");
  $("#read > .empty").hidden = true;
  a.hidden = false;
  $("h2", a).textContent = m.subject || "(no subject)";
  const line = (name, list) => (list?.length ? [el("dt", {}, name), el("dd", {}, ...people(list))] : []);
  $("dl", a).replaceChildren(...line("From", m.from), ...line("Answers to", (m.replyTo || []).filter((r) => !m.from?.some((f) => f.email === r.email))),
    ...line("To", m.to), ...line("Cc", m.cc), ...line("Bcc", m.bcc), el("dt", {}, "Date"), el("dd", {}, full.format(new Date(m.sentAt))));
  if (m.outside) $("dd", a)?.append(" ", el("span", { className: "outside" }, "Outside the company"));
  $(".pretends", a).hidden = !m.pretends;
  $(".pretends", a).textContent = `Be careful: the sender uses the name ${m.from?.map(shown).join(", ")}, but the email does not come from the company. Do not answer, pay or open links before you have asked the person in another way.`;
  $(".files", a).replaceChildren(...m.files.map((f) => el("li", {}, el("a", { href: fileHref(f, f.picture), ...(f.picture ? { target: "_blank", rel: "noopener" } : { download: f.name }) }, f.name), el("small", {}, size(f.size)))),
    el("li", {}, el("a", { href: fileHref({ blob: m.blobId, name: (m.subject || "email") + ".eml" }), title: "The email as it arrived, with all its headers" }, "Original"), el("small", {}, size(m.size))));
  $(".remote", a).hidden = !m.remote;
  $("header", a).scrollTop = 0;
  moves($("select", a), Object.keys(m.mailboxIds)[0]);
  renderTools();
  show(false);
  if (!m.keywords.$seen) await setSeen([id], true);
}

function close() {
  message = null;
  $("#read > .empty").hidden = false;
  $("#read article").hidden = true;
  $("#read iframe").removeAttribute("src");
}

const actions = {
  reply: () => compose.reply(at.account, message, false),
  "reply-all": () => compose.reply(at.account, message, true),
  forward: () => compose.forward(at.account, message),
  flag: async () => { const on = !message.keywords.$flagged; mark([message.id], "$flagged", on); await change([message.id], { flagged: on }); },
  unread: async () => { const id = message.id; location.hash = href(at.account, at.folder); await setSeen([id], false); },
  junk: () => move([message.id], byRole(Object.keys(message.mailboxIds).some((id) => folder(id)?.role === "junk") ? "inbox" : "junk")),
  delete: () => remove([message.id]),
};
for (const b of document.querySelectorAll("#read button[data-do]")) b.onclick = run(() => actions[b.dataset.do]());
$("#read select").onchange = run(async (e) => { const f = folder(e.target.value); e.target.value = ""; await move([message.id], f); });
$("#read .back").onclick = () => { location.hash = href(at.account, at.folder); };
$("#read .remote button").onclick = () => { $("#read .remote").hidden = true; show(true); };

const bulk = {
  read: () => setSeen([...chosen], true),
  unread: () => setSeen([...chosen], false),
  delete: () => remove([...chosen]),
};
for (const b of document.querySelectorAll("#bulk button")) b.onclick = run(() => bulk[b.dataset.do]());
$("#bulk select").onchange = run((e) => move([...chosen], folder(e.target.value)));
$("#all").onchange = (e) => { emails.forEach((x) => (e.target.checked ? chosen.add(x.id) : chosen.delete(x.id))); renderList(); };
$("#only").onchange = run(() => { emails = []; return load(); });
$("#more").onclick = run(more);
$("#empty").onclick = () => ask({ title: "Empty the folder?", text: `All emails in ${title(folder())} are deleted for good. It cannot be undone.`, ok: "Empty" }, async () => {
  await call("POST", "/api/empty", null, { account: at.account, folder: at.folder });
  location.hash = href(at.account, at.folder);
  await refresh();
});
$("#search").onsubmit = (e) => { e.preventDefault(); find(); };
$("#search input").oninput = (e) => { if (!e.target.value) find(); };
const find = run(async () => {
  search = $("#search input").value.trim();
  chosen.clear();
  emails = [];
  renderFolders();
  await load();
});

const newEmail = () => { document.body.classList.remove("menu"); compose.blank(at.account); };
$("#new").onclick = $("#new-small").onclick = newEmail;
$("#menu").onclick = (e) => { e.stopPropagation(); document.body.classList.toggle("menu"); };
document.addEventListener("click", (e) => { if (!e.target.closest("#side") || e.target.closest("#side a")) document.body.classList.remove("menu"); });
$("#logout").onclick = run(async () => {
  if (compose.dirty()) await compose.save();
  await call("POST", "/logout", null, {});
  location.href = "/signed-out";
});

$("#settings-open").onclick = () => {
  const d = $("#settings");
  $(".err", d).textContent = "";
  const fields = boxes.map((b) => el("textarea", { value: b.signature, maxLength: 4000 }));
  $(".signatures", d).replaceChildren(...boxes.map((b, i) => el("label", {}, el("span", {}, b.address), fields[i])));
  $("form", d).onsubmit = async (e) => {
    if (e.submitter?.value !== "ok") return;
    e.preventDefault();
    try {
      for (const [i, b] of boxes.entries()) if (fields[i].value !== b.signature) await call("PUT", "/api/signature", null, { account: b.account, text: fields[i].value });
      d.close();
      await refresh();
    } catch (x) { $(".err", d).textContent = x.message; }
  };
  d.showModal();
};

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") document.body.classList.remove("menu");
  if (e.ctrlKey || e.metaKey || e.altKey || e.target.closest("input, textarea, select, dialog, #write, #folders")) return;
  if (e.key === "Delete" && (chosen.size || message)) run(() => remove(chosen.size ? [...chosen] : [message.id]))();
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp" || !emails.length) return;
  e.preventDefault();
  const i = emails.findIndex((x) => x.id === at.id);
  const next = emails[i < 0 ? 0 : i + (e.key === "ArrowDown" ? 1 : -1)];
  if (next) { location.hash = href(at.account, at.folder, next.id); $(`#emails a[href="${href(at.account, at.folder, next.id)}"]`)?.scrollIntoView({ block: "nearest" }); }
});

// ---- where in the webmail ----

const go = run(async () => {
  const [account, id, email] = location.hash.slice(2).split("/").map(decodeURIComponent);
  const b = box(account) || boxes[0];
  const f = folder(id, b) || byRole("inbox", b);
  const moved = b.account !== at.account || f.id !== at.folder;
  const same = !moved && at.id === (email || "");
  at = { account: b.account, folder: f.id, id: (f.id === id && email) || "" };
  if (moved) {
    search = $("#search input").value = "";
    $("#only").value = "";
    chosen.clear();
    emails = [];
    total = 0;
  }
  if (!at.id) close();
  // What is being written stays open beside the list until another email is opened.
  if (at.id) await compose.hide();
  document.body.dataset.view = compose.visible() ? "write" : at.id ? "read" : "list";
  renderFolders();
  renderList();
  await Promise.all([moved ? load() : null, at.id && !same ? open() : null]);
});
addEventListener("hashchange", go);

compose.onview((visible) => {
  $("#read").hidden = visible;
  document.body.dataset.view = visible ? "write" : at.id && message ? "read" : "list";
  // A draft has no email to go back to.
  if (!visible && at.id && !message) location.replace(href(at.account, at.folder));
});

let polling = false;
async function poll() {
  if (document.hidden || polling || !boxes.length) return;
  polling = true;
  try { await refresh(); $("#offline").hidden = true; } catch (e) {
    if (e instanceof SignedOut) failed(e);
    else $("#offline").hidden = false;
  }
  polling = false;
}
setInterval(poll, 30e3);
document.addEventListener("visibilitychange", poll);

run(async () => {
  await refresh();
  const to = new URLSearchParams(location.search).get("mailto");
  if (to !== null) history.replaceState(null, "", "/");
  await go();
  if (to !== null) compose.mailto(at.account, to);
})();
