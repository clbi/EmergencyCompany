"use strict";
// The network map (ADR 0034). In a block of its own, so that other scripts on
// the page can have the same names.
{
  const $ = (id) => document.getElementById(id);

  const el = (tag, props = {}, ...children) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else if (v !== false && v != null) e.setAttribute(k, v);
    }
    for (const c of children) if (c != null) e.append(c);
    return e;
  };

  const interval = 15000;
  // The symbol says the same as the colour.
  const states = { ok: ["✓", "reached"], warning: ["!", "check this"], failed: ["✕", "not reached"], unknown: ["?", "not tested"] };
  // What the technician has opened stays open when the map is updated.
  const open = new Set();

  const mark = (state) => {
    const [symbol, text] = states[state] || states.unknown;
    return el("span", { class: "map-mark " + state, role: "img", "aria-label": text, title: text }, symbol);
  };

  // node is a part of the map. The first address is always shown, the rest when it is opened.
  const node = (key, n, facts = [], body = null, cls = "") => {
    const shown = facts.filter(([, v]) => v != null && v !== "");
    const d = el("details", { class: `map-node ${n.state} ${cls}`, open: open.has(key) ? "" : null },
      el("summary", {}, mark(n.state), el("span", { class: "map-name" }, n.name), el("span", { class: "map-addr mono" }, n.addr || "")),
      el("dl", { class: "facts" }, ...shown.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])));
    d.addEventListener("toggle", () => { if (d.open) open.add(key); else open.delete(key); });
    return el("div", { class: "map-part" }, d, body);
  };

  const status = (n) => ["Status", (states[n.state] || states.unknown)[1] + (n.detail ? ": " + n.detail : "")];

  const service = (host, s) => node(`service/${host.name}/${s.workload}`, s, [
    status(s), ["Address", s.addr], ["Tried on", s.port], ["Name", s.dns],
    ["Web page", s.url ? el("a", { href: s.url, target: "_blank", rel: "noopener" }, s.url) : null],
    ["Runs as", s.workload]]);

  const cardText = (c) => `${c.name}${c.use ? ` (${c.use})` : ""}: ${c.noCable ? "no cable" : c.addresses.join(", ") || "no address of its own"}`;

  const host = (h) => {
    const roles = [h.router ? "router" : null, h.conductor ? "conductor on the same machine" : null].filter(Boolean);
    const group = (title, list) => list.length ? [el("h3", {}, title), el("div", { class: "map-services" }, ...list.map((s) => service(h, s)))] : [];
    const body = el("div", { class: "map-inside" },
      ...group("Services", h.services.filter((s) => !s.app)), ...group("Own apps", h.services.filter((s) => s.app)));
    return node("host/" + h.name, { ...h, name: `Host ${h.name}${roles.length ? ` (${roles.join(", ")})` : ""}` },
      [status(h), ...h.cards.map((c) => ["Network card", cardText(c)])], h.services.length ? body : null, "map-host");
  };

  const seen = (t) => t ? new Date(t).toLocaleString("en-GB", { dateStyle: "short", timeStyle: "short" }) : "never";

  const computers = (m) => {
    const n = m.computers.length;
    const list = n ? el("table", {},
      el("thead", {}, el("tr", {}, el("th", {}, "Computer"), el("th", {}, "Address"), el("th", {}, "Last checked in"))),
      el("tbody", {}, ...m.computers.map((c) => el("tr", {}, el("td", {}, c.name), el("td", { class: "mono" }, c.addresses.join(", ") || "–"), el("td", {}, seen(c.lastSeen)))))) : null;
    return node("computers", { state: "unknown", name: n ? `Computers (${n})` : "Computers", addr: m.network ? "via DHCP" : "" },
      [["Status", m.computersNote || (n ? "the computers check in by themselves; the conductor does not try them" : "no computers are connected to client management yet")],
        ["Computers", list]]);
  };

  // problems lists what is wrong, in the order it is best looked at: the first often explains the rest.
  const problems = (m) => {
    const out = [];
    const add = (name, n) => { if (n.state === "failed" || n.state === "warning") out.push({ name, ...n, title: name }); };
    add("Internet", m.internet);
    if (m.router) add("Router", m.router);
    add("Conductor", m.conductor);
    for (const h of m.hosts) add("Host " + h.name, h);
    for (const h of m.hosts) for (const s of h.services) add(s.name, s);
    return out;
  };

  const render = (m) => {
    const wrong = problems(m);
    const failed = wrong.filter((p) => p.state === "failed").length;
    const v = $("map-verdict");
    if (!m.hosts.length) {
      v.className = "verdict";
      v.textContent = "No host is paired yet. The map grows as the plan builds the environment.";
    } else if (failed) {
      v.className = "verdict failed";
      v.textContent = failed === 1 ? "One part cannot be reached." : `${failed} parts cannot be reached. Start with the first one; it may explain the others.`;
    } else if (wrong.length || m.warning) {
      v.className = "verdict warning";
      v.textContent = "Everything answers, but there is something to look at.";
    } else {
      v.className = "verdict ok";
      v.textContent = "Everything that can be tested is reached.";
    }
    $("map-problems").replaceChildren(
      ...(m.warning ? [el("li", {}, mark("warning"), el("span", {}, el("b", {}, "Addresses: "), m.warning))] : []),
      ...wrong.map((p) => el("li", {}, mark(p.state), el("span", {}, el("b", {}, p.title + ": "), p.detail || ""))));

    const r = m.router;
    const top = [node("internet", { ...m.internet, name: "Internet" },
      [status(m.internet), ["Test", el("a", { href: "internet.html" }, "Test the way out step by step")]])];
    if (r) {
      top.push(el("div", { class: "map-link " + m.internet.state }, el("span", { class: "mono" }, r.wan ? `${r.wan} on ${r.wanCard}` : r.wanCard || "")),
        node("router", { ...r, name: "Router and firewall", addr: r.lan }, [status(r), ["Runs on", "the host " + r.host],
          ["Internet side", [r.wanCard, r.wan].filter(Boolean).join(", ")], ["Company side", [r.lanCard, r.lan].filter(Boolean).join(", ")]]),
        el("div", { class: "map-link " + r.state }, el("span", { class: "mono" }, r.lanCard || "")));
    }
    const n = m.network;
    const lan = el("div", { class: "map-lan" },
      el("div", { class: "map-bus" }, el("b", {}, "Company network"), n ? el("span", { class: "mono" }, n.subnet) : el("span", {}, "not chosen yet"),
        n ? el("span", { class: "help" }, `computers get ${n.dhcpStart}–${n.dhcpEnd} via DHCP`) : null),
      node("conductor", { ...m.conductor, addr: m.conductor.addresses.join(", ") }, [["Status", m.conductor.detail || "you are looking at it now"], ["Address", m.conductor.addresses.join(", ")]]),
      ...m.hosts.map(host),
      ...m.unpaired.map((u) => node("unpaired/" + u.name, { ...u, name: `Host ${u.name} (not paired)`, addr: u.addresses.join(", ") }, [status(u)])),
      computers(m));
    // Keep the keyboard focus on the part that has it.
    const all = () => [...$("map").querySelectorAll("summary")];
    const at = all().indexOf(document.activeElement);
    $("map").replaceChildren(...top, lan);
    if (at >= 0 && all()[at]) all()[at].focus();
    $("map").hidden = false;
    $("map-checked").textContent = "Tried " + new Date(m.checked).toLocaleTimeString("en-GB") + ".";
  };

  const load = async () => {
    // Nobody is looking at a hidden tab, so the services are left alone.
    if (!document.hidden) {
      try {
        const r = await fetch("api/network/map");
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || r.statusText);
        render(j);
      } catch (e) {
        $("map-verdict").className = "verdict failed";
        $("map-verdict").textContent = "The map could not be updated: " + e.message;
      }
    }
    setTimeout(load, interval);
  };
  load();
}
