// The search dialog.
import { $, el, call } from "./dom.js";

const words = (text) => text.normalize("NFC").match(/[\p{L}\p{N}]+/gu) || [];

// marked gives the part of text around the first found word, with the found
// words marked.
function marked(text, found) {
  const at = text.search(found);
  const start = at > 80 ? text.indexOf(" ", at - 60) + 1 || at : 0;
  const part = (start ? "… " : "") + text.slice(start, start + 240) + (text.length > start + 240 ? " …" : "");
  const out = [];
  let end = 0;
  for (const m of part.matchAll(found)) {
    out.push(part.slice(end, m.index), el("mark", {}, m[0]));
    end = m.index + m[0].length;
  }
  return [...out, part.slice(end)];
}

// setup returns a function that opens the dialog. title gives the name of the
// open channel, line the head of a message, and show goes to a message.
export function setup({ current, title, line, show }) {
  const d = $("#search"), f = $("form", d).elements, list = $("ol", d), note = $(".note", d), more = $(".more", d);
  let asked = 0, wait = null, last = null;

  async function find(before = 0) {
    clearTimeout(wait);
    const n = ++asked;
    const text = f.text.value.trim(), channel = f.here.checked ? current() : 0;
    if (!before) last = null;
    if (!words(text).length) { list.replaceChildren(); note.textContent = ""; more.hidden = true; return; }
    try {
      const p = await call("POST", "/api/search", { text, channel, before });
      if (n !== asked) return;
      const found = new RegExp("(?<![\\p{L}\\p{N}])(?:" + words(text).join("|") + ")[\\p{L}\\p{N}]*", "giu");
      const rows = p.messages.map((m) => el("li", {}, el("button", { type: "button", onclick: () => { d.close(); show(m); } },
        el("small", {}, line(m)),
        m.text ? el("span", {}, ...marked(m.text, found)) : null,
        ...(m.files || []).map((x) => el("span", {}, "📎 ", ...marked(x.name, found))))));
      if (before) list.append(...rows); else { list.replaceChildren(...rows); list.scrollTop = 0; }
      last = p.messages.at(-1)?.id;
      more.hidden = !p.more;
      note.textContent = list.children.length ? "" : "Nothing was found.";
    } catch (e) { if (n === asked) note.textContent = e.message; }
  }

  $("form", d).onsubmit = (e) => { e.preventDefault(); if (e.submitter?.value === "cancel") d.close(); else find(); };
  f.text.oninput = () => { clearTimeout(wait); wait = setTimeout(find, 250); };
  f.here.onchange = () => find();
  more.onclick = () => find(last);
  return () => {
    $(".here", d).hidden = !current();
    if (!current()) f.here.checked = false;
    $(".here span", d).textContent = "Only in " + title();
    d.showModal();
    f.text.select();
    find(); // there may be new messages since the last time
  };
}
