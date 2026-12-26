import { $, el, call, signIn } from "./dom.js";
import { format } from "./format.js";
import { complete, mentionIn } from "./mentions.js";
import { chips, choose } from "./reactions.js";
import * as notify from "./notify.js";
import { attached, uploads } from "./files.js";
import { setup as setupSearch } from "./search.js";

let me = null;
let people = new Map(); // uid -> person
let channels = new Map(); // id -> channel
const loaded = new Map(); // id -> { messages: Map(id -> message), more, newer }, where newer means that the latest are missing
let current = 0;
let newFrom = 0; // messages after this one are new in the open channel
let replyTo = null; // the message being answered
let editing = null; // the message being changed
let unsent = null; // { text, nonce } of a message that may not have arrived
let emojis = []; // the reactions there are
let active = 0; // the message whose buttons are shown on a phone
let picking = 0; // the message that a reaction is being chosen for
const drafts = new Map(); // channel -> what has been written but not sent
const files = uploads($("#uploads"), () => current, grow);

// ---- names ----

const name = (uid) => {
  const p = people.get(uid);
  return p ? p.name || uid : uid;
};
const others = (c) => c.members.filter((u) => u !== me.uid);
const title = (c) => (c.kind === "direct" ? others(c).map(name).join(", ") : c.name);

function about(c) {
  switch (c.kind) {
    case "all": return "Everyone in the company";
    case "info": return "Everyone reads, administrators write";
    case "group": return "Everyone in the group " + c.name;
    case "direct": return others(c).map((u) => people.get(u)?.title).filter(Boolean).join(", ");
  }
  return c.topic || "";
}

// ---- the list of channels ----

function renderChannels() {
  const all = [...channels.values()].filter((c) => !c.archived || c.id === current);
  const byName = (a, b) => title(a).localeCompare(title(b));
  const section = (heading, list, add) => list.length || add ? el("section", {},
    el("h3", {}, heading, add || null),
    el("ul", {}, ...list.map(item))) : null;
  const plus = (label, dialog) => {
    const b = el("button", { type: "button", className: "ghost", title: label, onclick: dialog }, "+");
    b.setAttribute("aria-label", label);
    return b;
  };
  const kind = (...ks) => all.filter((c) => ks.includes(c.kind) && c.member).sort(byName);
  const nodes = [
    section("Company", [...kind("info"), ...kind("all")]),
    section("Groups", kind("group")),
    section("Channels", kind("open", "private"), plus("New channel", newChannel)),
    section("Direct messages", kind("direct").sort((a, b) => b.lastMessage - a.lastMessage), plus("New message", newDirect)),
    section("Channels you can join", all.filter((c) => !c.member).sort(byName)),
  ];
  $("#channels").replaceChildren(...nodes.filter(Boolean));
  const unread = [...channels.values()].reduce((n, c) => n + (c.member && !c.archived ? c.unread : 0), 0);
  $("#menu .count").textContent = unread || "";
  document.title = (unread ? `(${unread}) ` : "") + (channels.has(current) ? title(channels.get(current)) : "Chat");
}

function item(c) {
  const a = el("a", { href: "/channels/" + c.id, onclick: (e) => {
    if (e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault();
    open(c.id);
  } }, el("span", {}, (c.kind === "private" ? "🔒 " : "") + title(c)));
  if (c.id === current) a.setAttribute("aria-current", "page");
  if (c.unread) a.append(el("b", { className: "count", title: c.unread + " unread" + (c.mentions ? ", you are mentioned" : "") }, (c.mentions ? "@ " : "") + (c.unread > 99 ? "99+" : c.unread)));
  return el("li", {}, a);
}

// ---- the open channel ----

function renderHead() {
  const c = channels.get(current);
  $("#title h2").textContent = c ? title(c) : "";
  $("#title p").textContent = c ? about(c) : "";
  $("#info").hidden = !c;
  $("#compose").hidden = !c || !c.canWrite;
  $("#readonly").hidden = !c || c.canWrite;
  if (!c) return;
  $("#text").placeholder = "Write to " + title(c);
  $("#join").hidden = c.member || c.archived;
  $("#readonly span").textContent = c.archived ? "The channel is archived. It can be read but not written in."
    : c.member ? "Only administrators write here." : "You are reading a channel you are not in.";
}

const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
const day = new Intl.DateTimeFormat(undefined, { weekday: "long", day: "numeric", month: "long" });
const full = new Intl.DateTimeFormat(undefined, { dateStyle: "full", timeStyle: "short" });

const atBottom = () => { const l = $("#log"); return l.scrollHeight - l.scrollTop - l.clientHeight < 60; };
const toBottom = () => { $("#log").scrollTop = $("#log").scrollHeight; };

function renderLog() {
  const l = loaded.get(current);
  const c = channels.get(current);
  if (!l || !c) { $("#log").replaceChildren(); return; }
  const out = [];
  if (l.more) out.push(el("button", { type: "button", className: "ghost older", onclick: older }, "Show earlier messages"));
  let before = null, divided = false;
  for (const m of l.messages.values()) {
    const date = new Date(m.created);
    const newDay = !before || new Date(before.created).toDateString() !== date.toDateString();
    if (newDay) out.push(el("h3", { className: "day" }, day.format(date)));
    let divider = false;
    if (!divided && newFrom && m.id > newFrom && m.author !== me.uid && before) {
      divider = divided = true;
      out.push(el("div", { className: "new" }, "New"));
    }
    // Messages in a row from the same person are kept together.
    const follows = !newDay && !divider && before.author === m.author && m.created - before.created < 5 * 60e3 && !m.replyTo;
    out.push(renderMessage(m, c, follows));
    before = m;
  }
  if (!l.messages.size) out.push(el("p", { className: "empty" }, "Nothing has been written here yet."));
  if (l.newer) out.push(el("button", { type: "button", className: "ghost older", onclick: later }, "Show later messages"));
  $("#log").replaceChildren(...out);
}

function renderMessage(m, c, follows) {
  const date = new Date(m.created);
  const box = el("article", { id: "m" + m.id, className: "message" + (follows ? " follows" : "") + (m.author === me.uid ? " mine" : "") + (m.mentions?.includes(me.uid) ? " to-me" : "") + (m.id === active ? " active" : "") + (m.id === picking ? " picking" : "") });
  box.onclick = (e) => {
    if (matchMedia("(hover: hover)").matches || e.target.closest("a, button")) return;
    active = active === m.id ? 0 : m.id;
    picking = 0;
    renderLog();
  };
  if (!follows) {
    box.append(el("header", {}, el("b", {}, name(m.author)),
      el("time", { dateTime: date.toISOString(), title: full.format(date) }, clock.format(date))));
  }
  if (m.replyTo) {
    const q = m.replyTo;
    box.append(el("blockquote", {}, el("b", {}, name(q.author)), " ", q.deleted ? "The message has been deleted." : q.text || "📎 " + q.file));
  }
  box.append(m.deleted ? el("p", { className: "deleted" }, "The message has been deleted.")
    : !m.text && !m.edited ? "" : el("div", { className: "text" }, ...format(m.text, mentionIn(m, me.uid, name)), m.edited ? el("small", { title: full.format(new Date(m.edited)) }, " (edited)") : null));
  if (m.files) box.append(attached(m.files));
  if (!m.deleted) {
    const act = (label, fn) => el("button", { type: "button", className: "ghost", onclick: fn }, label);
    const mine = m.author === me.uid, canReact = c.member && !c.archived;
    box.append(chips(m, me.uid, name, canReact, react) || "");
    box.append(el("div", { className: "actions" }, ...(m.id === picking ? choose(m, me.uid, emojis, react) : [
      canReact ? act("React", () => { picking = m.id; renderLog(); $(".picking .emoji")?.focus(); }) : null,
      c.canWrite ? act("Reply", () => setContext(m, null)) : null,
      mine && c.canWrite ? act("Edit", () => setContext(null, m)) : null,
      mine || (me.admin && c.kind !== "direct") ? confirmed("Delete", () => remove(m)) : null])));
  }
  return box;
}

// confirmed is a button that has to be pressed twice.
function confirmed(label, fn) {
  const b = el("button", { type: "button", className: "ghost", onclick: () => {
    if (b.dataset.sure) return fn();
    b.dataset.sure = "1";
    b.textContent = label + "?";
    setTimeout(() => { delete b.dataset.sure; b.textContent = label; }, 4000);
  } }, label);
  return b;
}

const fail = (e) => { $("#msg").textContent = e.message; };

async function react(m, emoji, on) {
  active = picking = 0;
  try { merge(m.channel, [await call("PUT", `/api/messages/${m.id}/reactions`, { emoji, on })]); } catch (e) { fail(e); }
  const stay = atBottom();
  renderLog();
  if (stay) toBottom();
}

async function remove(m) {
  try { merge(m.channel, [await call("DELETE", "/api/messages/" + m.id)]); renderLog(); } catch (e) { fail(e); }
}

// merge puts messages among the loaded ones, in order.
function merge(id, messages) {
  const l = loaded.get(id);
  if (!l) return;
  const last = l.newer ? [...l.messages.keys()].at(-1) : Infinity;
  for (const m of messages) {
    if (m.id > last) continue; // there are others in between, see later
    l.messages.set(m.id, m);
    // Answers show the beginning of the message.
    for (const o of l.messages.values()) {
      if (o.replyTo?.id === m.id) Object.assign(o.replyTo, { text: [...m.text].slice(0, 200).join(""), deleted: m.deleted, file: m.files?.[0].name });
    }
  }
  l.messages = new Map([...l.messages].sort((a, b) => a[0] - b[0]));
}

async function open(id, push = true) {
  const c = channels.get(id);
  if (!c) return;
  active = picking = 0;
  if (loaded.get(id)?.newer) loaded.delete(id);
  drafts.set(current, editing ? "" : $("#text").value);
  current = id;
  newFrom = c.unread ? c.lastRead : 0;
  if (push && location.pathname !== "/channels/" + id) history.pushState(null, "", "/channels/" + id);
  document.body.classList.remove("menu");
  $("#msg").textContent = "";
  setContext(null, null);
  $("#text").value = drafts.get(id) || "";
  files.render();
  renderHead();
  grow(); // after the head, which shows the field: a hidden one has no height
  renderChannels();
  renderLog();
  await refresh(id);
  if (current === id) toBottom();
  if (matchMedia("(hover: hover)").matches) $("#text").focus();
}

// refresh gets the latest messages. What is loaded is kept if the two parts
// meet, otherwise there would be a gap.
async function refresh(id) {
  try {
    const had = loaded.get(id);
    if (had?.newer) {
      // Someone is reading old messages: only bring those up to date.
      merge(id, (await call("GET", `/api/channels/${id}/messages?after=${had.messages.keys().next().value}`)).messages);
      if (current === id) renderLog();
      return;
    }
    const p = await call("GET", `/api/channels/${id}/messages`);
    if (!had || !p.messages.some((m) => had.messages.has(m.id))) loaded.set(id, { messages: new Map(), more: p.more });
    const stay = atBottom();
    merge(id, p.messages);
    if (current !== id) return;
    renderLog();
    if (stay) toBottom();
    markRead();
  } catch (e) { fail(e); }
}

async function older() {
  const id = current, l = loaded.get(id);
  const first = l.messages.keys().next().value;
  try {
    const p = await call("GET", `/api/channels/${id}/messages?before=${first}`);
    l.more = p.more;
    merge(id, p.messages);
    if (current !== id) return;
    const log = $("#log"), from = log.scrollHeight - log.scrollTop;
    renderLog();
    log.scrollTop = log.scrollHeight - from;
  } catch (e) { fail(e); }
}

async function later() {
  const id = current, l = loaded.get(id);
  try {
    const p = await call("GET", `/api/channels/${id}/messages?after=${[...l.messages.keys()].at(-1)}`);
    l.newer = false;
    merge(id, p.messages);
    // Something may have been written since the answer was sent.
    l.newer = p.more || [...l.messages.keys()].at(-1) < (channels.get(id)?.lastMessage || 0);
    if (current !== id) return;
    const log = $("#log"), at = log.scrollTop;
    renderLog();
    log.scrollTop = at;
  } catch (e) { fail(e); }
}

// jump opens a channel at a message, and gets what is around it if needed.
async function jump(id, message, push = true) {
  if (!channels.has(id)) return fail(new Error("The channel does not exist, or you are not in it."));
  if (id !== current) await open(id, push);
  document.body.classList.remove("menu");
  try {
    if (!loaded.get(id)?.messages.has(message)) {
      const [to, from] = await Promise.all([`before=${message + 1}`, `after=${message}`].map((q) => call("GET", `/api/channels/${id}/messages?${q}`)));
      if (!to.messages.some((m) => m.id === message)) throw new Error("The message does not exist.");
      if (current !== id) return;
      loaded.set(id, { messages: new Map(), more: to.more });
      merge(id, [...to.messages, ...from.messages]);
      loaded.get(id).newer = from.more;
      renderLog();
    }
  } catch (e) { return fail(e); }
  if (current !== id) return;
  const box = $("#m" + message);
  box.scrollIntoView({ block: "center" });
  box.classList.add("found");
  setTimeout(() => $("#m" + message)?.classList.remove("found"), 3000);
}

// markRead says that what is shown has been read, if someone is looking.
async function markRead() {
  const c = channels.get(current), l = loaded.get(current);
  if (!c?.member || !l || l.newer || document.hidden || !document.hasFocus() || !atBottom()) return;
  const last = [...l.messages.keys()].at(-1) || 0;
  if (last <= c.lastRead) return;
  c.lastRead = last;
  c.unread = c.mentions = 0;
  renderChannels();
  notify.tidy(channels);
  await call("POST", `/api/channels/${c.id}/read`, { message: last }).catch(() => {});
}

// ---- writing ----

function setContext(reply, edit) {
  if (editing && !edit) $("#text").value = "";
  replyTo = reply;
  editing = edit;
  const box = $("#context");
  box.hidden = !reply && !edit;
  if (reply) $("span", box).textContent = "Reply to " + name(reply.author) + ": " + (reply.text || "📎 " + reply.files[0].name).slice(0, 100);
  if (edit) {
    $("span", box).textContent = "Change the message";
    $("#text").value = edit.text;
  }
  $("#send").textContent = edit ? "Save" : "Send";
  $("#attach").hidden = !!edit;
  if (reply || edit) $("#text").focus();
  grow();
}

function grow() {
  const t = $("#text");
  t.style.height = "auto";
  t.style.height = Math.min(t.scrollHeight + 2, innerHeight * 0.4) + "px";
}

async function submit() {
  const id = current, text = $("#text").value.trim();
  const attach = editing ? [] : files.problem(id) ? null : files.ids(id);
  if ($("#send").disabled) return;
  if (!attach) return fail(new Error(files.problem(id)));
  if (!text && !attach.length && !editing?.files) return;
  $("#send").disabled = true;
  $("#msg").textContent = "";
  try {
    let m;
    if (editing) m = await call("PUT", "/api/messages/" + editing.id, { text });
    else {
      // The same nonce is used when a message is sent again, so that it is
      // not written twice if only the answer was lost.
      if (unsent?.text !== text || unsent.channel !== id || unsent.files !== attach.join()) unsent = { text, channel: id, files: attach.join(), nonce: Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("") };
      m = await call("POST", `/api/channels/${id}/messages`, { text, replyTo: replyTo?.id || 0, files: attach, nonce: unsent.nonce });
      unsent = null;
      files.sent(id);
      const c = channels.get(id);
      if (c) c.lastMessage = c.lastRead = Math.max(c.lastMessage, m.id);
    }
    merge(id, [m]);
    drafts.delete(id);
    if (current !== id) return;
    const wasEdit = editing;
    $("#text").value = "";
    setContext(null, null);
    if (!wasEdit) newFrom = 0;
    if (!wasEdit && loaded.get(id).newer) { loaded.delete(id); await refresh(id); }
    renderLog();
    if (!wasEdit) toBottom();
  } catch (e) { fail(e); } finally { $("#send").disabled = false; }
}

// ---- dialogs ----

// picker fills box with a list of people to choose among, and returns a
// function that gives the chosen ones.
function picker(box, without) {
  const list = [...people.values()].filter((p) => p.active && !without.includes(p.uid));
  const search = el("input", { type: "search", placeholder: "Search people" });
  search.setAttribute("aria-label", "Search people");
  const rows = list.map((p) => {
    const check = el("input", { type: "checkbox", value: p.uid });
    return { p, check, row: el("label", { className: "choice" }, check, " " + (p.name || p.uid), p.title ? el("small", {}, " " + p.title) : null) };
  });
  search.oninput = () => {
    const q = search.value.toLowerCase();
    for (const r of rows) r.row.hidden = !r.check.checked && !(r.p.name + " " + r.p.uid + " " + (r.p.title || "")).toLowerCase().includes(q);
  };
  // Enter in the search field must not send the form.
  search.onkeydown = (e) => { if (e.key === "Enter") e.preventDefault(); };
  box.replaceChildren(search, el("div", { className: "list" }, ...rows.map((r) => r.row)));
  return () => rows.filter((r) => r.check.checked).map((r) => r.p.uid);
}

// show opens a dialog. on is called with the pressed button's value and the
// dialog stays open if it throws.
function show(dialog, on) {
  const form = $("form", dialog), err = $(".err", dialog);
  err.textContent = "";
  form.onsubmit = async (e) => {
    e.preventDefault();
    const v = e.submitter?.value || "cancel";
    if (v === "cancel") return dialog.close();
    try { await on(v, form.elements); dialog.close(); } catch (x) { err.textContent = x.message; }
  };
  dialog.showModal();
}

function newChannel() {
  const d = $("#new-channel");
  $("form", d).reset();
  const chosen = picker($(".people", d), [me.uid]);
  show(d, async (_, f) => {
    const c = await call("POST", "/api/channels", { name: f.name.value, topic: f.topic.value, kind: f.kind.value, members: chosen() });
    channels.set(c.id, c);
    open(c.id);
  });
}

function newDirect() {
  const d = $("#new-direct");
  const chosen = picker($(".people", d), [me.uid]);
  show(d, async () => {
    if (!chosen().length) throw new Error("Choose at least one person.");
    await direct(chosen());
  });
}

async function direct(uids, push = true) {
  const c = await call("POST", "/api/direct", { members: uids });
  channels.set(c.id, c);
  await open(c.id, push);
}

function details() {
  const c = channels.get(current), d = $("#details");
  if (!c) return;
  const own = c.kind === "open" || c.kind === "private";
  $("h2", d).textContent = title(c);
  $(".about", d).textContent = about(c);
  $(".manage", d).hidden = !c.canManage;
  $("[value=archive]", d).hidden = !c.canManage;
  $("[value=archive]", d).textContent = c.archived ? "Open the channel again" : "Archive the channel";
  $("[value=leave]", d).hidden = !own || !c.member;
  $(".invite", d).hidden = !own || !c.member || c.archived;
  const f = $("form", d).elements;
  f.name.value = c.name;
  f.topic.value = c.topic || "";
  const chosen = picker($(".people", d), c.members);
  $(".members", d).replaceChildren(...c.members.slice().sort((a, b) => name(a).localeCompare(name(b))).map((uid) => {
    const p = people.get(uid);
    const li = el("li", {}, name(uid), p?.title ? el("small", {}, " " + p.title) : null, p?.active ? null : el("small", {}, " (no longer active)"));
    if (c.canManage && uid !== me.uid) {
      li.append(confirmed("Remove", async () => {
        try { await call("DELETE", `/api/channels/${c.id}/members/${encodeURIComponent(uid)}`); li.remove(); } catch (e) { $(".err", d).textContent = e.message; }
      }));
    }
    return li;
  }));
  show(d, async (v) => {
    const set = (archived) => call("PUT", "/api/channels/" + c.id, { name: f.name.value, topic: f.topic.value, archived });
    if (v === "save") await set(!!c.archived);
    if (v === "archive") await set(!c.archived);
    if (v === "leave") await call("DELETE", `/api/channels/${c.id}/members/${encodeURIComponent(me.uid)}`);
    if (v === "add") {
      if (!chosen().length) throw new Error("Choose at least one person.");
      await call("POST", `/api/channels/${c.id}/members`, { members: chosen() });
    }
    await loadState();
  });
}

// ---- what happens ----

let wantState = null;

async function loadState() {
  const s = await call("GET", "/api/state");
  me = s.me;
  people = new Map(s.people.map((p) => [p.uid, p]));
  channels = new Map(s.channels.map((c) => [c.id, c]));
  for (const id of loaded.keys()) if (!channels.has(id)) loaded.delete(id);
  emojis = s.reactions;
  $("#me").textContent = me.name;
  notify.start(me.uid, (channel, message) => jump(channel, message));
  notify.tidy(channels);
  if (current && !channels.has(current)) {
    current = 0;
    $("#msg").textContent = "You are no longer in the channel.";
    renderLog();
  }
  renderHead();
  renderChannels();
}

function onEvent(e) {
  if (e.type === "state") {
    // Several changes in a row become one question.
    clearTimeout(wantState);
    wantState = setTimeout(() => loadState().then(() => { const s = atBottom(); renderLog(); if (s) toBottom(); }).catch(fail), 200);
  }
  if (e.type === "read") {
    const c = channels.get(e.channel);
    if (!c || e.lastRead < c.lastRead) return;
    c.lastRead = e.lastRead;
    if (e.lastRead >= c.lastMessage) c.unread = c.mentions = 0;
    renderChannels();
    notify.tidy(channels);
  }
  if (e.type === "message") {
    const m = e.message, c = channels.get(m.channel);
    if (c && m.id > c.lastMessage) {
      c.lastMessage = m.id;
      if (m.author !== me.uid) c.unread++;
      if (m.mentions?.includes(me.uid)) c.mentions++;
    }
    const stay = atBottom();
    merge(m.channel, [m]);
    if (m.channel === current) {
      renderLog();
      if (stay) toBottom();
      markRead();
    }
    // The first message of a conversation comes before the channel is known.
    if (e.notify?.includes(me.uid) && !(c?.lastRead >= m.id)) {
      notify.tell(m.channel, m.id, name(m.author) + (!c || (c.kind === "direct" && others(c).length < 2) ? "" : " in " + title(c)), m.text || "📎 " + m.files.map((f) => f.name).join(", "));
    }
    renderChannels();
  }
}

// connect opens the stream of events. Each time it opens, also after a lost
// connection, the page asks for what it may have missed.
function connect() {
  const es = new EventSource("/api/events");
  es.addEventListener("ready", async () => {
    $("#offline").hidden = true;
    try {
      await loadState();
      for (const id of loaded.keys()) if (id !== current) loaded.delete(id);
      if (current) await refresh(current);
      else await route();
    } catch (e) { fail(e); }
  });
  es.onmessage = (e) => { if (me) onEvent(JSON.parse(e.data)); };
  es.onerror = async () => {
    $("#offline").hidden = false;
    if (es.readyState !== EventSource.CLOSED) return; // the browser tries again
    // The answer was not a stream: signed out, or the chat is being restarted.
    const r = await fetch("/api/me").catch(() => null);
    if (r?.status === 401) return signIn();
    setTimeout(connect, 3000);
  };
}

// route opens the channel or person in the address.
async function route() {
  const [, kind, what] = location.pathname.split("/");
  if (kind === "people" && what) {
    const uid = decodeURIComponent(what);
    if (uid !== me.uid) {
      try { await direct([uid], false); history.replaceState(null, "", "/channels/" + current); return; } catch (e) { fail(e); }
    }
  }
  const id = Number(what);
  if (kind === "channels" && channels.has(id)) {
    const message = Number(location.hash.match(/^#m(\d+)$/)?.[1]);
    return message ? jump(id, message, false) : open(id, false);
  }
  const first = [...channels.values()].find((c) => c.kind === "all") || channels.values().next().value;
  if (first) {
    await open(first.id, false);
    if (kind === "channels") $("#msg").textContent = "The channel does not exist, or you are not in it.";
  }
}

$("#compose").onsubmit = (e) => { e.preventDefault(); submit(); };
$("#text").oninput = grow;
$("#text").onkeydown = (e) => {
  // On a phone the Enter key makes a new line, since there is no Shift.
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing && matchMedia("(hover: hover)").matches) { e.preventDefault(); submit(); }
  if (e.key === "Escape" && (replyTo || editing)) setContext(null, null);
};
$("#context button").onclick = () => setContext(null, null);
$("#attach").onclick = () => $("#choose").click();
$("#choose").onchange = (e) => { files.add(e.target.files); e.target.value = ""; };
$("#text").onpaste = (e) => {
  // Spreadsheets put a picture of the text next to the text.
  if (editing || !e.clipboardData.files.length || e.clipboardData.types.includes("text/plain")) return;
  e.preventDefault();
  files.add(e.clipboardData.files);
};
// Files can be dropped anywhere. Outside a channel where one may write they
// are ignored, since the browser would otherwise leave the page.
const canDrop = () => channels.get(current)?.canWrite && !editing && !$("dialog[open]");
addEventListener("dragover", (e) => {
  if (!e.dataTransfer.types.includes("Files")) return;
  e.preventDefault();
  e.dataTransfer.dropEffect = canDrop() ? "copy" : "none";
  $("main").classList.toggle("drop", !!canDrop());
});
addEventListener("dragleave", (e) => { if (!e.relatedTarget) $("main").classList.remove("drop"); });
addEventListener("drop", (e) => {
  $("main").classList.remove("drop");
  if (!e.dataTransfer.types.includes("Files")) return;
  e.preventDefault();
  if (canDrop()) files.add(e.dataTransfer.files);
});
$("#find").onclick = setupSearch({
  current: () => current,
  title: () => title(channels.get(current)),
  line: (m) => [name(m.author), channels.has(m.channel) ? title(channels.get(m.channel)) : "", full.format(new Date(m.created))].filter(Boolean).join(" · "),
  show: (m) => jump(m.channel, m.id),
});
$("#menu").onclick = () => document.body.classList.toggle("menu");
document.addEventListener("click", (e) => {
  if (!e.target.closest("#side, #menu, dialog")) document.body.classList.remove("menu");
  if (picking && e.target.isConnected && !e.target.closest(".picking")) { picking = 0; renderLog(); }
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  document.body.classList.remove("menu");
  if (picking) { picking = 0; renderLog(); }
});
complete($("#compose"), $("#text"), () => (channels.get(current)?.members || []).filter((u) => u !== me.uid && people.get(u)?.active).map((u) => people.get(u)).sort((a, b) => a.name.localeCompare(b.name)));
// The keyboard on an iPhone covers the page instead of making it smaller.
visualViewport?.addEventListener("resize", () => {
  if (visualViewport.scale !== 1) return;
  const covered = innerHeight - visualViewport.height > 1;
  document.body.style.height = covered ? visualViewport.height + "px" : "";
  if (covered) scrollTo(0, 0);
});
$("#info").onclick = details;
$("#join").onclick = async () => {
  try { await call("POST", `/api/channels/${current}/members`, { members: [me.uid] }); await loadState(); } catch (e) { fail(e); }
};
$("#logout").onclick = () => show($("#signout"), async (v) => {
  // First, since what follows ends the session that turnOff needs.
  await notify.turnOff().catch(() => {});
  if (v === "all") await call("DELETE", "/api/sessions");
  else await call("POST", "/logout").catch(() => {});
  location.href = "/";
});
// The latest message stays in view when the field below grows.
let stuck = true;
$("#log").onscroll = () => { stuck = atBottom(); if (stuck) markRead(); };
new ResizeObserver(() => { if (stuck) toBottom(); }).observe($("#log"));
addEventListener("focus", markRead);
document.addEventListener("visibilitychange", markRead);
addEventListener("popstate", route);
connect();
