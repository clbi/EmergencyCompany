"use strict";
// Runs on every page in the kiosk. On the conductor it tells how to get back from
// the pages that are opened from there; on all others it adds the button.
// background.js may run it on a page that already has it.
if (!globalThis.ecBack) {
  globalThis.ecBack = true;
  const back = () => chrome.runtime.sendMessage("back");

  function note() {
    const nav = document.querySelector("nav");
    if (!nav) return;
    const p = document.createElement("p");
    p.className = "kiosk-note";
    const key = document.createElement("kbd");
    key.textContent = "Alt+Home";
    p.append("Links to other pages open in full screen. ", key, " brings you back here.");
    nav.append(p);
  }

  // The button is in a shadow tree with its own style, so that the page's style
  // does not reach it, and a strict Content-Security-Policy does not stop it.
  function button() {
    const host = document.createElement("ec-back");
    const root = host.attachShadow({ mode: "closed" });
    const css = new CSSStyleSheet();
    css.replaceSync(`
      :host { all:initial !important; position:fixed !important; left:12px !important; bottom:12px !important; z-index:2147483647 !important; }
      button { display:flex; align-items:center; gap:10px; margin:0; padding:10px 16px 10px 12px; border:2px solid #c4f25a; border-radius:12px;
        background:#0c2b20; color:#e6f1ea; font:600 15px/1.2 system-ui, sans-serif; cursor:pointer; box-shadow:0 4px 18px rgb(0 0 0 / .35); }
      button:hover { background:#123a2c; }
      button:focus-visible { outline:3px solid #c4f25a; outline-offset:3px; }
      svg { width:20px; height:20px; fill:none; stroke:#c4f25a; stroke-width:2.2; stroke-linecap:round; stroke-linejoin:round; }
      kbd { font:500 12px/1 system-ui, sans-serif; color:#a3bfb1; }
      @media print { :host { display:none !important; } }`);
    root.adoptedStyleSheets = [css];
    const b = document.createElement("button");
    b.type = "button";
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", "M11 5l-7 7 7 7M4 12h16");
    svg.append(path);
    const key = document.createElement("kbd");
    key.textContent = "Alt+Home";
    b.append(svg, "Back to the conductor", key);
    b.addEventListener("click", back);
    root.append(b);
    document.documentElement.append(host);
    // Some pages replace everything in the document when they start.
    new MutationObserver(() => { if (!host.isConnected) document.documentElement?.append(host); })
      .observe(document, { childList: true, subtree: true });
  }

  const start = () => {
    if (!(document.documentElement instanceof HTMLElement)) return;
    location.origin === "http://localhost:8080" ? note() : button();
  };
  document.readyState === "loading" ? document.addEventListener("DOMContentLoaded", start) : start();
}
