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

async function api(method, path, body) {
  const r = await fetch("api/mail" + path, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

// The page may be served without HTTPS, and then the browser has no
// clipboard for scripts; the old way still works there.
async function copy(text, button) {
  try {
    if (navigator.clipboard) await navigator.clipboard.writeText(text);
    else {
      const t = el("textarea", { readonly: "" });
      t.value = text;
      document.body.append(t);
      t.select();
      const ok = document.execCommand("copy");
      t.remove();
      if (!ok) throw new Error("not copied");
    }
    button.textContent = "Copied";
  } catch {
    button.textContent = "Select and copy the text";
  }
  setTimeout(() => { button.textContent = "Copy"; }, 2000);
}

function copyable(text, label) {
  const b = el("button", { class: "small", "aria-label": "Copy " + label }, "Copy");
  b.addEventListener("click", () => copy(text, b));
  return el("div", { class: "copyable" }, el("span", { class: "mono" }, text), b);
}

function facts(dl, rows) {
  dl.replaceChildren(...rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
}

const states = { ok: "In place", missing: "Missing", wrong: "Something else is there", unknown: "Not checked" };

function showRecords(s) {
  const c = s.check;
  const n = c ? c.records.filter((r) => r.state === "ok").length : 0;
  $("dns-help").textContent = !c ? "The records could not be checked right now." : n === c.records.length
    ? "All the records are in place at the domain's DNS provider."
    : "Add these where the domain " + s.domain + " is registered. Email to and from others works when all of them are in place. Inside the company it works already.";
  $("dns").tBodies[0].replaceChildren(...(c ? c.records : []).map((r) => el("tr", {},
    el("td", {}, copyable(r.name, "the name")),
    el("td", {}, r.type),
    el("td", {}, r.value ? copyable(r.value, "the value") : el("span", {}, "the company's public IPv4 address"), el("div", { class: "help" }, r.purpose)),
    el("td", { class: "state-" + r.state }, el("b", {}, states[r.state]),
      r.state === "wrong" && r.found ? el("div", { class: "help mono" }, r.found.join("\n")) : null,
      r.advice ? el("div", { class: "help" }, r.advice) : null))));
  $("check-status").textContent = c ? "Checked " + new Date(c.time).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }) : "";
}

function showWay(s) {
  const c = s.check || {};
  const rows = [["Email in", s.forward
    ? "Forward TCP 25 in the internet provider's router to " + s.forward + ". Our own router lets it through to the email server."
    : "Our router lets TCP 25 through to the email server. Send an email from outside to test it."]];
  if (s.relay) rows.push(["Email out", "Through " + s.relay.host + ", port " + s.relay.port]);
  else if (s.check) {
    rows.push(["Email out", c.out
      ? el("span", { class: "err" }, "Blocked: no email server on the internet answered on TCP 25. Ask the internet provider to open it, or use a relay below.")
      : "Open: other email servers answer on TCP 25."]);
    rows.push(["Reverse name (PTR)", c.reverseOK ? c.reverse + " – as it should be"
      : (c.reverse ? "Now " + c.reverse + ". " : "") + "Ask the internet provider to set it to " + s.host + (c.address ? " for " + c.address : "") + ". Many email servers refuse email without it."]);
  }
  facts($("way"), rows);
}

let relayShown = false;

function show(s) {
  $("status").className = "conn";
  $("main").hidden = !!s.off;
  if (s.off) { $("status").textContent = s.off; return; }
  const sv = s.server;
  $("status").textContent = s.waiting || (sv && !sv.ready ? "The email server has a problem: " + sv.problem : "The email server is running.");
  if (sv && !sv.ready) $("status").className = "conn down";
  showRecords(s);
  showWay(s);
  $("test-card").hidden = !sv || !sv.ready;
  const queue = (sv && sv.queue) || [];
  $("queue-box").hidden = queue.length === 0;
  $("queue").tBodies[0].replaceChildren(...queue.map((q) => el("tr", {}, el("td", {}, q.from || "(automatic)"), el("td", {}, q.to),
    el("td", { class: "nowrap" }, new Date(q.since).toLocaleString("en-GB")), el("td", {}, q.error || "–"))));
  facts($("users"), [
    ["Webmail", el("a", { href: s.webmail, rel: "noopener", target: "_blank" }, s.webmail)],
    ["Address", "username@" + s.domain + ", and the address under Users if it is in the same domain"],
    ["Groups", "Each group has the address group@" + s.domain + " and a mailbox that its members share"],
    ["Other email programs", "Server " + s.host + ", IMAP port 993 and SMTP port 465 (SSL/TLS), the whole address as username and the password from the directory. On the company network or through the VPN."]]);
  $("relay-off").hidden = !s.relay;
  if (!relayShown) { // not over what somebody is writing
    relayShown = true;
    const f = $("relay").elements;
    for (const k of ["host", "username", "spfInclude"]) f[k].value = (s.relay && s.relay[k]) || "";
    f.port.value = s.relay ? s.relay.port : 587;
    f.password.value = "";
    f.password.placeholder = s.relay && s.relay.username ? "unchanged" : "";
  }
}

let timer = null;

async function load() {
  clearTimeout(timer);
  try {
    show(await api("GET", ""));
  } catch (e) {
    $("status").textContent = "Could not get the status: " + e.message;
    $("status").className = "conn down";
  }
  timer = setTimeout(load, 15000);
}

$("check").addEventListener("click", async () => {
  $("check").disabled = true;
  $("check-status").textContent = "Checking …";
  try { show(await api("POST", "/check")); } catch (e) { $("check-status").textContent = e.message; }
  $("check").disabled = false;
});

$("test").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const to = $("test").elements.to.value.trim();
  $("test-status").textContent = "Sending …";
  try {
    await api("POST", "/test", { to });
    $("test-status").textContent = "On its way to " + to + ". If it cannot be delivered it shows below.";
    setTimeout(load, 3000);
  } catch (e) { $("test-status").textContent = e.message; }
});

async function relay(method, body) {
  $("relay-err").textContent = "";
  try {
    const s = await api(method, "/relay", body);
    relayShown = false;
    show(s);
  } catch (e) { $("relay-err").textContent = e.message; }
}
$("relay").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = $("relay").elements;
  relay("PUT", { host: f.host.value.trim(), port: Number(f.port.value), username: f.username.value.trim(), password: f.password.value, spfInclude: f.spfInclude.value.trim() });
});
$("relay-off").addEventListener("click", () => relay("DELETE"));
load();
