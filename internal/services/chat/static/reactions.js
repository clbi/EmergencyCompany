// The reactions under a message, and the row to choose one from.
import { el } from "./dom.js";

export function chips(m, me, name, can, react) {
  if (!m.reactions) return null;
  return el("div", { className: "reactions" }, ...m.reactions.map((r) => {
    const mine = r.people.includes(me), who = r.people.map(name).join(", ");
    const b = el("button", { type: "button", title: who, disabled: !can, onclick: () => react(m, r.emoji, !mine) }, r.emoji + " " + r.people.length);
    b.setAttribute("aria-pressed", mine);
    b.setAttribute("aria-label", r.emoji + " " + who);
    return b;
  }));
}

export function choose(m, me, all, react) {
  return all.map((emoji) => {
    const mine = !!m.reactions?.find((r) => r.emoji === emoji)?.people.includes(me);
    const b = el("button", { type: "button", className: "ghost emoji", onclick: () => react(m, emoji, !mine) }, emoji);
    b.setAttribute("aria-pressed", mine);
    return b;
  });
}
