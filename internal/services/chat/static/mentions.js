// Mentions: how they look in a message, and the list of people that appears
// when an @ is written.
import { $, el } from "./dom.js";

// mentionIn returns the function that format uses for the @names in a message.
// It gives the length of the name and what to show, or null if it is not a
// mention. The server has decided who is mentioned.
export function mentionIn(m, me, name) {
  if (!m.mentions) return null;
  // An earlier person with a reused user name is called anna#0.
  const uids = new Map(m.mentions.map((u) => [u.replace(/#\d+$/, ""), u]));
  return (written) => {
    // A user name has at most 32 characters. A long row of dots after one would
    // otherwise take so long that the page stops for everyone in the channel.
    let w = written.slice(0, 64).toLowerCase();
    for (;;) {
      const uid = uids.get(w);
      if (uid) return [w.length, el("span", { className: "mention" + (uid === me ? " me" : ""), title: uid }, "@" + name(uid))];
      if (w === "all") return [3, el("span", { className: "mention" + (m.mentions.includes(me) ? " me" : "") }, "@all")];
      if (!/[._-]$/.test(w)) return null;
      w = w.slice(0, -1);
    }
  };
}

// complete suggests people while a name is being written after an @. people
// gives those in the channel.
export function complete(form, text, people) {
  const box = el("div", { id: "suggest", hidden: true });
  box.setAttribute("role", "listbox");
  box.setAttribute("aria-label", "People to mention");
  form.append(box);
  text.setAttribute("aria-autocomplete", "list");
  text.setAttribute("aria-controls", "suggest");
  let start = 0, at = 0;

  const close = () => { box.hidden = true; text.removeAttribute("aria-activedescendant"); };
  const mark = (i) => {
    at = (i + box.children.length) % box.children.length;
    [...box.children].forEach((o, j) => o.setAttribute("aria-selected", j === at));
    text.setAttribute("aria-activedescendant", box.children[at].id);
    box.children[at].scrollIntoView({ block: "nearest" });
  };
  const pick = (uid) => {
    text.setRangeText("@" + uid + " ", start, text.selectionStart, "end");
    close();
    text.focus();
    text.dispatchEvent(new Event("input"));
  };
  const update = () => {
    const before = text.value.slice(0, text.selectionStart);
    const m = /(?:^|[^\p{L}\p{N}_@./])@([\p{L}\p{N}._-]*)$/u.exec(before);
    if (!m || text.selectionStart !== text.selectionEnd) return close();
    start = before.length - m[1].length - 1;
    const q = m[1].toLowerCase();
    const hits = people().filter((p) => p.uid.startsWith(q) || p.name.toLowerCase().split(/\s+/).some((w) => w.startsWith(q)));
    if ("all".startsWith(q)) hits.push({ uid: "all", name: "Everyone in the channel" });
    if (!hits.length) return close();
    box.replaceChildren(...hits.slice(0, 50).map((p, i) => {
      // mousedown would take the focus, and close the keyboard on a phone.
      const o = el("div", { id: "suggest-" + i, onmousedown: (e) => e.preventDefault(), onclick: () => pick(p.uid) }, p.name || p.uid, el("small", {}, " @" + p.uid));
      o.dataset.uid = p.uid;
      o.setAttribute("role", "option");
      return o;
    }));
    box.hidden = false;
    mark(0);
  };
  text.addEventListener("input", update);
  text.addEventListener("click", update);
  text.addEventListener("blur", close);
  // Before the field's own keys: Enter chooses instead of sending.
  form.addEventListener("keydown", (e) => {
    if (box.hidden || e.target !== text || e.isComposing) return;
    if (e.key === "ArrowDown") mark(at + 1);
    else if (e.key === "ArrowUp") mark(at - 1);
    else if ((e.key === "Enter" && !e.shiftKey) || e.key === "Tab") pick(box.children[at].dataset.uid);
    else if (e.key === "Escape") close();
    else return;
    e.preventDefault();
    e.stopPropagation();
  }, true);
  text.addEventListener("keyup", (e) => { if (["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) update(); });
}
