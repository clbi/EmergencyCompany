"use strict";
const $ = (s) => document.querySelector(s);

async function call(method, path, body) {
  const opt = { method, headers: { "X-Requested-With": "vpn" } };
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

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  Object.assign(e, props || {});
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

async function load() {
  const list = await call("GET", "/api/enheter");
  $("#empty").hidden = list.length > 0;
  $("#list").replaceChildren(...list.map((p) => {
    const del = el("button", { type: "button", className: "danger", textContent: "Remove" });
    del.onclick = async () => {
      if (!confirm("Remove " + p.name + "? The device will no longer reach the VPN.")) return;
      try { await call("DELETE", "/api/enheter/" + p.id); await load(); } catch (e) { $("#msg").textContent = e.message; }
    };
    return el("li", {},
      el("div", { className: "top" }, el("b", { textContent: p.name }),
        el("small", { textContent: "Added " + new Date(p.created).toLocaleDateString("en-GB") })),
      el("div", {}, "Address in the VPN: ", el("span", { className: "secret", textContent: p.address })),
      el("div", { className: "actions" }, del));
  }));
}

document.addEventListener("DOMContentLoaded", async () => {
  $("#add").onsubmit = async (ev) => {
    ev.preventDefault();
    $("#msg").textContent = "";
    try {
      const c = await call("POST", "/api/enheter", { name: $("#name").value });
      $("#new-title").textContent = c.name;
      $("#qr").src = c.qr;
      const url = URL.createObjectURL(new Blob([c.config], { type: "text/plain" }));
      $("#download").href = url;
      $("#download").download = c.filename;
      $("#name").value = "";
      $("#new").showModal();
      await load();
    } catch (e) { $("#msg").textContent = e.message; }
  };
  $("#close").onclick = () => { $("#new").close(); $("#qr").removeAttribute("src"); };
  $("#logout").onclick = async () => { await call("POST", "/logout"); location.href = "/login"; };
  try {
    $("#me").textContent = (await call("GET", "/api/me")).user;
    await load();
  } catch (e) { $("#msg").textContent = e.message; }
});
