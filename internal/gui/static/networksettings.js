"use strict";
// The network settings (ADR 0036). In a block of its own, like the map.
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

  const call = async (path, body) => {
    const r = await fetch("api/network/settings" + path, body === undefined ? {} :
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  };

  let view = null; // what the form was made from
  let forms = []; // one per machine: { machine, read() }
  let timer = null;

  const field = (label, control, help) => el("label", {}, label, control, help ? el("span", { class: "help" }, help) : null);
  const cardLabel = (c) => `${c.name}, ${c.carrier ? "cable connected" : "no cable"} (${c.mac})`;

  const cardSelect = (cards, chosen, empty) => {
    const s = el("select", {}, empty && !chosen ? el("option", { value: "" }, empty) : null, ...cards.map((c) => el("option", { value: c.name }, cardLabel(c))));
    if (chosen && !cards.some((c) => c.name === chosen)) s.prepend(el("option", { value: chosen }, `${chosen} (missing)`));
    s.value = chosen || "";
    return s;
  };

  const roleOf = (m) => [m.conductor ? "conductor" : null, m.router ? "host and router" : m.host ? "host" : null].filter(Boolean).join(", ");

  const machine = (m) => {
    const title = el("legend", {}, `${m.name} (${roleOf(m)})`);
    if (m.error) return { machine: m, node: el("fieldset", {}, title, el("p", { class: "help" }, m.error)), read: () => null };
    const n = m.network;
    const card = cardSelect(m.cards || [], n.interface, "All wired cards");
    const dhcp = el("input", { type: "checkbox" });
    dhcp.checked = n.dhcp;
    const input = (value, placeholder) => {
      const i = el("input", { type: "text", placeholder, spellcheck: "false", autocomplete: "off" });
      i.value = value;
      return i;
    };
    const address = input(n.address, "10.20.0.2/24");
    const gateway = input(n.gateway, "none");
    const dns = input((n.dns || []).join(", "), "none");
    const toggle = () => { for (const i of [address, gateway, dns]) i.disabled = dhcp.checked; };
    dhcp.addEventListener("change", toggle);
    toggle();
    const none = (v) => (/^(none|-)$/i.test(v.trim()) ? "" : v.trim());
    return {
      machine: m, card,
      node: el("fieldset", {}, title, el("div", { class: "grid" },
        field("Network card to the company network (LAN)", card),
        field("Address with prefix", address),
        field("Gateway on the LAN", gateway, m.router ? "Normally none: the router reaches the internet through its other card." : "Normally the router's address (.1)."),
        field("DNS servers on the LAN", dns, m.router ? "Normally none." : "Normally the router's address (.1)."),
        // A machine that runs the services must have a static address.
        m.host && !n.dhcp ? null : el("label", { class: "check" }, dhcp, "Get the address via DHCP"))),
      read: () => dhcp.checked ? { interface: card.value, dhcp: true, address: "", gateway: "", dns: null } :
        { interface: card.value, dhcp: false, address: address.value.trim(), gateway: none(gateway.value), dns: none(dns.value).split(/[\s,]+/).filter(Boolean) },
    };
  };

  const same = (a, b) => a.interface === b.interface && a.dhcp === b.dhcp && a.address === b.address && a.gateway === b.gateway && (a.dns || []).join() === (b.dns || []).join();

  const renderForm = (v) => {
    forms = v.machines.map(machine);
    const nodes = forms.map((f) => f.node);
    const plan = [];
    const router = forms.find((f) => f.machine.router && !f.machine.error);
    if (v.wan && router) {
      const wan = cardSelect(router.machine.cards || [], v.wan);
      wan.id = "net-wan";
      // Swapped cards are the usual mistake: choosing one moves the other.
      let lan = router.card.value;
      router.card.addEventListener("change", () => { if (router.card.value === wan.value) wan.value = lan; lan = router.card.value; });
      let last = wan.value;
      wan.addEventListener("change", () => { if (router.card.value === wan.value) { router.card.value = last; lan = last; } last = wan.value; });
      plan.push(field("Network card to the internet (WAN)", wan, `On ${router.machine.name}. It gets its address from the internet provider.`));
    }
    if (v.subnet) {
      const subnet = el("input", { type: "text", id: "net-subnet", spellcheck: "false", autocomplete: "off", disabled: v.subnetFixed ? "" : null });
      subnet.value = v.subnet;
      plan.push(field("The company's IP network", subnet, v.subnetFixed || "The machines' addresses above must be in it. All services get new addresses and restart, and the computers get new ones via DHCP."));
    }
    if (plan.length) nodes.push(el("fieldset", {}, el("legend", {}, "The plan"), el("div", { class: "grid" }, ...plan)));
    $("net-fields").replaceChildren(...nodes);
    $("net-form").hidden = !nodes.length;
  };

  // Counts on by itself, since the page loses the conductor when the address changes.
  let ends = 0;
  const renderLeft = () => {
    const s = Math.max(0, Math.round((ends - Date.now()) / 1000));
    if ($("net-left")) $("net-left").textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  };
  setInterval(renderLeft, 1000);

  const renderPending = (p) => {
    const box = $("net-pending");
    $("net-form").hidden = !!p || !forms.length;
    box.hidden = !p;
    if (!p) return;
    if (!p.confirm) {
      box.replaceChildren(el("h2", {}, "Changing the settings…"), el("p", { class: "help" }, "The conductor checks that the machines answer before the change is kept."));
      return;
    }
    ends = Date.now() + p.seconds * 1000;
    // The buttons are kept between updates, so that a press is not lost.
    if (!$("net-left")) {
      const press = (path) => async (ev) => {
        for (const b of box.querySelectorAll("button")) b.disabled = true;
        $("net-pending-error").textContent = "";
        try { await call(path, {}); } catch (e) { $("net-pending-error").textContent = e.message; }
        for (const b of box.querySelectorAll("button")) b.disabled = false;
        refresh();
      };
      box.replaceChildren(el("h2", {}, "Do the new settings work?"),
        el("p", { class: "help" }, "Open this page from another computer on the company network", p.url ? " at " : null, p.url ? el("a", { href: p.url }, p.url) : null,
          ", sign in and keep the settings there. That shows that the conductor can be reached. Otherwise the old settings come back in ", el("b", { id: "net-left" }), "."),
        el("p", { class: "actions" }, el("button", { type: "button", class: "primary", onclick: press("/confirm") }, "Keep the new settings"),
          el("button", { type: "button", onclick: press("/revert") }, "Go back to the old settings")),
        el("div", { id: "net-pending-error", class: "err", role: "alert" }));
    }
    renderLeft();
  };

  const refresh = async (reset) => {
    clearTimeout(timer);
    let next = 5000;
    try {
      const v = await call("");
      const pending = !!v.pending, was = !!(view && view.pending);
      // What the technician has typed stays until something has changed.
      if (!view || reset || (was && !pending)) renderForm(v);
      view = v;
      renderPending(v.pending);
      $("net-result").className = "verdict " + (v.resultOK ? "ok" : "failed");
      $("net-result").textContent = pending ? "" : v.result || "";
      $("net-warnings").replaceChildren(...v.warnings.map((w) => el("li", {}, el("span", {}, w))));
      if (!pending) $("net-pending").replaceChildren();
      next = pending ? 1000 : 15000;
    } catch (e) {
      // While the address changes the page cannot reach the conductor; the link is still shown.
      if (!view || !view.pending) $("net-error").textContent = "The settings could not be read: " + e.message;
      next = 2000;
    }
    timer = setTimeout(refresh, next);
  };

  $("net-reset").addEventListener("click", () => { $("net-error").textContent = ""; refresh(true); });

  $("net-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const req = { machines: {} };
    for (const f of forms) {
      const n = f.read();
      if (n && !same(n, f.machine.network)) req.machines[f.machine.id] = n;
    }
    if ($("net-wan") && $("net-wan").value !== view.wan) req.wan = $("net-wan").value;
    if ($("net-subnet") && $("net-subnet").value.trim() !== view.subnet) req.subnet = $("net-subnet").value.trim();
    const button = $("net-form").querySelector("button.primary");
    button.disabled = true;
    $("net-error").textContent = "";
    try {
      await call("", req);
      await refresh();
    } catch (e) {
      $("net-error").textContent = e.message;
    }
    button.disabled = false;
  });

  refresh();
}
