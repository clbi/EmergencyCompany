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

let view = { apps: [], hosts: [], secrets: [], registries: [], templates: [], domain: "", step: {} };
let editing = ""; // the name of the app in the form, when it is being changed
let openLog = "";
let busy = "";
let signInGroups; // set in the file, not in the form; must not disappear

async function call(method, path, body) {
  const r = await fetch("api/apps" + path, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) {
    const j = await r.json().catch(() => ({}));
    throw new Error(j.error || r.statusText);
  }
  return r.status === 204 ? null : r.json();
}

const lines = (id) => $(id).value.split("\n").map((l) => l.trim()).filter(Boolean);

function pairs(id, what) {
  const out = {};
  for (const l of lines(id)) {
    const i = l.indexOf("=");
    if (i < 1) throw new Error(`${what}: write "${l}" as VARIABLE=value`);
    out[l.slice(0, i).trim()] = l.slice(i + 1).trim();
  }
  return out;
}

function parsePort(l) {
  const m = /^(\d+)(?::(\d+))?(?:\/(tcp|udp))?$/.exec(l);
  if (!m) throw new Error(`Other ports: write "${l}" as 1883/tcp or 8000:80/tcp`);
  const p = { port: Number(m[1]) };
  if (m[2]) p.container = Number(m[2]);
  if (m[3]) p.proto = m[3];
  return p;
}

const showPort = (p) => p.port + (p.container ? ":" + p.container : "") + "/" + (p.proto || "tcp");
const showPairs = (o) => Object.entries(o || {}).map(([k, v]) => k + "=" + v).join("\n");

function fillForm(a) {
  editing = a ? a.name : "";
  $("form-title").textContent = a ? "Change " + a.name : "Add an app";
  $("save").textContent = a ? "Save" : "Add";
  $("cancel").hidden = !a;
  a = a || {};
  $("name").value = a.name || "";
  $("name").readOnly = !!editing;
  $("image").value = a.image || "";
  $("port").value = a.port || "";
  $("data").value = a.data || "";
  // The router can also be named in the file, or a host that is not paired.
  if (a.host && ![...$("host").options].some((o) => o.value === a.host)) $("host").append(el("option", { value: a.host }, a.host));
  $("host").value = a.host || "";
  $("owner").value = a.owner || "";
  $("env").value = showPairs(a.env);
  $("secrets").value = showPairs(a.secrets);
  $("ports").value = (a.ports || []).map(showPort).join("\n");
  $("args").value = (a.args || []).join("\n");
  $("redirects").value = ((a.signIn || {}).redirects || []).join("\n");
  signInGroups = (a.signIn || {}).groups;
  $("form-err").textContent = "";
  showURL();
}

// The forms for the ready-made apps are drawn once, so that what is typed stays.
function drawTemplates() {
  if ($("templates").childElementCount || !view.templates.length) return;
  $("templates").replaceChildren(...view.templates.map((t) => {
    const name = el("input", { value: t.name, required: "", "aria-label": `Name of ${t.title}`, pattern: "[a-z][a-z0-9\\-]{0,25}[a-z0-9]", autocomplete: "off" });
    const admin = el("input", { type: "email", required: "", placeholder: "first administrator's e-mail", "aria-label": `E-mail address of the first administrator of ${t.title}`, autocomplete: "off" });
    const err = el("div", { class: "err", role: "alert" });
    const add = el("button", { type: "submit" }, "Add " + t.title);
    return el("div", {},
      el("h3", {}, el("a", { href: t.source, target: "_blank", rel: "noopener" }, t.title)),
      el("p", { class: "help" }, t.description),
      el("form", { class: "inline", onsubmit: async (ev) => {
        ev.preventDefault();
        err.textContent = "";
        add.disabled = true;
        try {
          await call("POST", "/templates/" + t.id, { name: name.value.trim(), admin: admin.value.trim() });
          admin.value = "";
          await load();
          $("apps").scrollIntoView();
        } catch (e) { err.textContent = e.message; }
        add.disabled = false;
      } }, name, admin, add),
      err);
  }));
}

function showURL() {
  const n = $("name").value;
  $("signin-info").textContent = n && view.domain ? `Issuer https://id.${view.domain}, client ID app-${n}, client secret in the secret ${n}.sign-in, which is made for you.` : "";
  $("url").textContent = n && $("port").value && view.domain ? `https://${n}.${view.domain}` : "";
}

async function showLog(a, box) {
  try {
    const r = await fetch(`api/datorer/vardar/${encodeURIComponent(a.on)}/tjanster/app-${encodeURIComponent(a.name)}/logg?rader=200`);
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    box.textContent = j.text.trim() || "(the log is empty)";
    box.scrollTop = box.scrollHeight;
  } catch (e) {
    box.textContent = "Could not get the log: " + e.message;
  }
}

async function act(a, method, path, doing) {
  busy = a.name;
  $("list-err").textContent = "";
  $("status").textContent = doing;
  render();
  try {
    await call(method, "/app/" + encodeURIComponent(a.name) + path);
    if (method === "DELETE" && editing === a.name) fillForm(null);
  } catch (e) {
    $("list-err").textContent = a.name + ": " + e.message;
  }
  busy = "";
  await load();
}

function appRows(a) {
  const box = el("pre", { class: "log" });
  const open = openLog === a.name;
  if (open) showLog(a, box);
  const dis = busy === a.name ? "" : null;
  const bad = a.state !== "running" || a.restarts > 0 || (a.missing || []).length > 0;
  const row = el("tr", { class: bad ? "bad" : "" },
    el("td", {}, a.url ? el("a", { href: a.url, target: "_blank", rel: "noopener" }, a.name) : a.name),
    el("td", { class: "mono" }, a.image),
    el("td", {}, a.on),
    el("td", {}, el("span", { class: a.state === "running" ? "live on" : "live off" }, a.state + (a.restarts ? `, restarted ${a.restarts} time(s)` : "") + ((a.missing || []).length ? `; no value for the secret ${a.missing.join(", ")}` : ""))),
    el("td", { class: "actions" },
      el("button", { type: "button", onclick: () => { openLog = open ? "" : a.name; render(); } }, open ? "Hide log" : "Show log"),
      el("button", { type: "button", disabled: dis, title: "Download the image again and restart the app now", onclick: () => act(a, "POST", "/update", `Downloading ${a.image} and restarting ${a.name}…`) }, "Update now"),
      el("button", { type: "button", onclick: () => { fillForm(a); $("form").scrollIntoView(); $("image").focus(); } }, "Change"),
      removeButton(a, dis)));
  return open ? [row, el("tr", {}, el("td", { colspan: 5 }, box))] : [row];
}

// Removing asks once more in the button itself.
let removing = "";
function removeButton(a, dis) {
  const sure = removing === a.name;
  return el("button", { type: "button", class: "danger", disabled: dis, title: "The data stays on the host for 30 days", onclick: () => {
    if (!sure) { removing = a.name; render(); return; }
    removing = "";
    act(a, "DELETE", "", `Removing ${a.name}…`);
  } }, sure ? "Really remove?" : "Remove");
}

const wafModes = { block: "Block attacks", detect: "Only log attacks", off: "Off" };

async function setWAF(path, mode) {
  $("waf-err").textContent = "";
  try { await call("PUT", "/waf" + path, { mode }); } catch (e) { $("waf-err").textContent = e.message; }
  document.activeElement.blur();
  await load();
}
$("waf-mode").append(...Object.entries(wafModes).map(([k, v]) => el("option", { value: k }, v)));
$("waf-mode").addEventListener("change", (ev) => setWAF("", ev.target.value));

function wafRow(a, off) {
  if (a.direct) return el("tr", {}, el("td", {}, a.title), el("td", {}, `Not behind the firewall: ${a.direct}.`));
  const choice = el("select", { "aria-label": `Protection for ${a.title}`, disabled: off ? "" : null, onchange: (ev) => setWAF("/" + encodeURIComponent(a.name), ev.target.value) },
    ...Object.entries(wafModes).map(([k, v]) => el("option", { value: k }, v)),
    a.choice ? el("option", { value: "" }, "Use the default") : null);
  choice.value = a.mode;
  return el("tr", {}, el("td", {}, a.title), el("td", {}, choice));
}

function renderWAF(w) {
  $("waf").hidden = !w;
  // A list that someone is choosing in must not be drawn again.
  if (!w || $("waf").contains(document.activeElement) && document.activeElement.tagName === "SELECT") return;
  const st = w.step, off = w.mode === "off";
  $("waf-state").className = st.state === "failed" ? "err" : "help";
  $("waf-state").replaceChildren(...(st.state === "failed" ? ["The last change failed: " + st.error]
    : st.state === "running" ? ["Working: " + (st.message || "…")]
    : w.active ? [el("span", { class: "live on" }, "In use"), " ", el("a", { href: w.socd, target: "_blank", rel: "noopener" }, "Open it in socd")]
    : off ? [el("span", { class: "live off" }, "Turned off. The names go straight to the services.")]
    : ["In use when the plan has got to the step Web application firewall."]));
  $("waf-mode").value = w.mode;
  $("waf-apps").tBodies[0].replaceChildren(...w.apps.map((a) => wafRow(a, off)));
}

function render() {
  drawTemplates();
  renderWAF(view.waf);
  $("apps").hidden = !view.apps.length;
  $("none").hidden = view.apps.length > 0;
  $("apps").tBodies[0].replaceChildren(...view.apps.flatMap(appRows));
  const st = view.step;
  $("step").className = st.state === "failed" ? "err" : "help";
  $("step").style.whiteSpace = "pre-wrap";
  $("step").textContent = st.state === "failed" ? "The last deployment failed:\n" + st.error
    : st.state === "running" ? "Deploying: " + (st.message || "…")
    : st.state === "done" ? "" : "The apps are deployed when the plan has got to the step Own apps.";
  const host = $("host"), chosen = host.value;
  host.replaceChildren(...view.hosts.map((h, i) => el("option", { value: i ? h : "" }, h + (i ? "" : " (router)"))));
  if (chosen && !view.hosts.slice(1).includes(chosen)) host.append(el("option", { value: chosen }, chosen));
  host.value = chosen;
  const missing = [...new Set(view.apps.flatMap((a) => a.missing || []))];
  $("secret-list").replaceChildren(...view.secrets.map((s) => el("li", { class: "mono" }, s)),
    ...missing.map((s) => el("li", { class: "err" }, s + " has no value yet")));
  $("secret-names").replaceChildren(...[...missing, ...view.secrets].map((s) => el("option", { value: s })));
  $("registry-list").replaceChildren(...view.registries.map((r) => el("li", {}, "Signed in to " + r)));
}

async function load() {
  try {
    view = await call("GET", "");
    if (!busy) { $("status").textContent = ""; $("status").className = "conn"; }
    render();
  } catch (e) {
    $("status").textContent = "No contact with the conductor: " + e.message;
    $("status").className = "conn down";
  }
}

$("form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("form-err").textContent = "";
  try {
    const name = $("name").value.trim();
    if (!editing && view.apps.some((a) => a.name === name)) throw new Error(`There is already an app called ${name}. Choose Change in the list.`);
    const a = { name, image: $("image").value.trim(), env: pairs("env", "Environment variables"), secrets: pairs("secrets", "Secret variables"),
      ports: lines("ports").map(parsePort), args: lines("args") };
    for (const k of ["port", "owner"]) if ($(k).value) a[k] = Number($(k).value);
    for (const k of ["data", "host"]) if ($(k).value.trim()) a[k] = $(k).value.trim();
    if (lines("redirects").length) a.signIn = { redirects: lines("redirects"), ...(signInGroups ? { groups: signInGroups } : {}) };
    await call("PUT", "/app/" + encodeURIComponent(name), a);
    fillForm(null);
    await load();
  } catch (e) {
    $("form-err").textContent = e.message;
  }
});
$("cancel").addEventListener("click", () => fillForm(null));
$("name").addEventListener("input", showURL);
$("port").addEventListener("input", showURL);

$("secret-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("secret-err").textContent = "";
  try {
    await call("PUT", "/secrets/" + encodeURIComponent($("secret-name").value.trim()), { value: $("secret-value").value });
    ev.target.reset();
    await load();
  } catch (e) { $("secret-err").textContent = e.message; }
});
$("registry-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("registry-err").textContent = "";
  try {
    await call("PUT", "/registries/" + encodeURIComponent($("registry").value.trim()), { username: $("registry-user").value.trim(), password: $("registry-token").value });
    ev.target.reset();
    await load();
  } catch (e) { $("registry-err").textContent = e.message; }
});

load();
setInterval(load, 5000);
