"use strict";
// The menu on every page: an icon and a tooltip for each entry, who is signed in,
// and whether a new version waits. The links themselves are in each page's <nav>.
// A new page needs a row here; a test checks it.
// The block keeps the names here apart from the page's own script.
{
  const menu = {
    "./": ["M4 6h2M4 12h2M4 18h2M10 6h10M10 12h10M10 18h10", "Follow the rebuild step by step, and answer the questions it asks."],
    "users.html": ["M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7M2.5 20c.4-4 3-6 6.5-6s6.1 2 6.5 6M16 4.5a3.5 3.5 0 0 1 0 6.2M18 14.5c2 .8 3.2 2.7 3.5 5.5", "Create accounts and groups, import from CSV, and set up phones."],
    "datorer.html": ["M3 5h18v11H3zM9 20h6M12 16v4", "See the hosts and the computers, read logs, add a host and choose programs for Windows."],
    "network.html": ["M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4", "See every part of the network, its address and whether it answers."],
    "internet.html": ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18", "Test the internet connection, and get help when it does not work."],
    "apps.html": ["M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM17 14v6M14 17h6", "Run the company's own apps, or add a ready-made one."],
    "exportpaket.html": ["M4 8l8-4 8 4v8l-8 4-8-4zM4 8l8 4 8-4M12 12v8", "Load what was collected from the old environment, and the crisis documents."],
    "m365.html": ["M7 18a4 4 0 0 1-.5-8 5.5 5.5 0 0 1 10.6-1A4.5 4.5 0 0 1 17 18z", "Connect Microsoft 365: DNS records, accounts, licences and teams."],
    "mail.html": ["M3 6h18v12H3zM3 7l9 7 9-7", "Set up the company's own email: DNS records, a test email and a relay."],
    "backup.html": ["M4 12a8 8 0 1 0 2.5-5.8L4 8.5M4 4v4.5h4.5M12 8v4.5l3 1.8", "Prepare backup disks, see the latest backups and restore data."],
    "updates.html": ["M12 3v12M7 10l5 5 5-5M4 20h16", "See new versions, and choose when to look for them and install them."],
    "miljo.html": ["M8 7l-5 5 5 5M16 7l5 5-5 5M13.5 5l-3 14", "See the environment as code, with its history, and go back to an earlier version."],
    "avvikelser.html": ["M12 4L2.5 20h19zM12 10v4.5M12 17.2v.1", "See where reality differs from the environment's code, and fix it."],
    "logout": ["M10 4H5v16h5M14 8l4 4-4 4M18 12H9", "Sign out of the conductor in this browser."],
  };

  const nav = document.querySelector("nav");

  function decorate(link) {
    const [icon, tip] = menu[link.getAttribute("href")] || [];
    if (!icon) return;
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    svg.append(document.createElementNS(ns, "path"));
    svg.firstChild.setAttribute("d", icon);
    link.prepend(svg);
    link.dataset.tip = tip;
  }

  nav.setAttribute("aria-label", "Menu");
  for (const link of nav.querySelectorAll("a")) decorate(link);
  const brand = document.createElement("div");
  brand.className = "brand";
  const mark = document.createElement("span");
  mark.className = "mark";
  mark.append(...[1, 2, 3].map(() => document.createElement("i")));
  brand.append(mark, "EmergencyCompany");
  nav.prepend(brand);
  // On a small screen the menu is a strip: show the current page's entry.
  const current = nav.querySelector("[aria-current]");
  if (current && nav.scrollWidth > nav.clientWidth) nav.scrollLeft = current.offsetLeft - nav.clientWidth / 3;

  // Tooltips, for everything with data-tip: on hover, and on keyboard focus. The title
  // in data-tip-title is shown in bold above the text.
  const tip = document.createElement("div");
  tip.id = "tip";
  tip.setAttribute("role", "tooltip");
  document.body.append(tip);
  let tipFor = null;
  let tipTimer = null;

  function showTip(target) {
    tipFor = target;
    tip.replaceChildren(target.dataset.tip);
    if (target.dataset.tipTitle) {
      const title = document.createElement("b");
      title.textContent = target.dataset.tipTitle;
      tip.prepend(title);
    }
    target.setAttribute("aria-describedby", "tip");
    const r = target.getBoundingClientRect();
    const w = tip.offsetWidth, h = tip.offsetHeight, gap = 10;
    const side = nav.contains(target) && getComputedStyle(nav).position === "fixed";
    let x = side ? r.right + gap : r.left + r.width / 2 - w / 2;
    let y = side ? r.top + r.height / 2 - h / 2 : r.bottom + gap;
    if (!side && y + h > innerHeight) y = r.top - h - gap;
    x = Math.max(8, Math.min(x, innerWidth - w - 8));
    y = Math.max(8, Math.min(y, innerHeight - h - 8));
    tip.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
    tip.classList.add("shown");
  }

  function hideTip() {
    clearTimeout(tipTimer);
    if (tipFor) tipFor.removeAttribute("aria-describedby");
    tipFor = null;
    tip.classList.remove("shown");
  }

  document.addEventListener("pointerover", (ev) => {
    if (ev.pointerType === "touch") return;
    const target = ev.target.closest("[data-tip]");
    if (target === tipFor) return;
    // The first one waits a moment; moving on to the next shows it at once.
    const open = tip.classList.contains("shown");
    hideTip();
    if (target) tipTimer = setTimeout(showTip, open ? 0 : 250, target);
  });
  document.documentElement.addEventListener("pointerleave", hideTip);
  document.addEventListener("focusin", (ev) => {
    const target = ev.target.closest("[data-tip]");
    hideTip();
    if (target && target.matches(":focus-visible")) showTip(target);
  });
  document.addEventListener("focusout", hideTip);
  document.addEventListener("pointerdown", hideTip);
  document.addEventListener("scroll", hideTip, true);
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") hideTip(); });

  // Shows who is signed in, with a link to sign out.
  fetch("api/me").then((r) => (r.ok ? r.json() : null)).then((me) => {
    if (!me) return;
    const who = document.createElement("span");
    who.textContent = "Signed in as " + me.user;
    const a = document.createElement("a");
    a.href = "logout";
    a.textContent = "Sign out";
    decorate(a);
    document.getElementById("me").replaceChildren(who, a);
  });
  // Shows on every page that a new version waits (ADR 0033).
  fetch("api/updates/summary").then((r) => (r.ok ? r.json() : null)).then((u) => {
    const link = document.querySelector('nav a[href="updates.html"]');
    if (!u || !link || !(u.available || u.running)) return;
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = u.running ? "updating" : "new version";
    if (u.available) link.dataset.tip += ` ${u.available} is ready.`;
    link.append(" ", badge);
  });
}
