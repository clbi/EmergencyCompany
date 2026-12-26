// Turns the text of a message into nodes. Text never becomes HTML: only the
// elements made here can be in a message.
import { el } from "./dom.js";

const inline = /`([^`\n]+)`|\*\*(\S(?:[^\n]*?\S)?)\*\*|\*([^\s*](?:[^*\n]*[^\s*])?)\*|(https?:\/\/[^\s<>"]+)|@([a-z0-9][a-z0-9._-]*)/gi;

// mention is from mentionIn, or null.
function nodes(text, mention) {
  const out = [];
  let at = 0;
  for (const m of text.matchAll(inline)) {
    let end = m.index + m[0].length;
    let node;
    if (m[1] !== undefined) node = el("code", {}, m[1]);
    else if (m[2] !== undefined) node = el("strong", {}, ...nodes(m[2], mention));
    else if (m[3] !== undefined) node = el("em", {}, ...nodes(m[3], mention));
    else if (m[5] !== undefined) {
      // The @ in an email address is not a mention.
      const hit = !/[\p{L}\p{N}_@./]$/u.test(text.slice(0, m.index)) && mention?.(m[5]);
      if (!hit) continue;
      end = m.index + 1 + hit[0];
      node = hit[1];
    } else {
      // A full stop or bracket after an address is not part of it.
      let u = m[4].replace(/[.,;:!?'*]+$/, "");
      if (u.endsWith(")") && !u.includes("(")) u = u.slice(0, -1);
      end = m.index + u.length;
      node = el("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, u);
    }
    if (m.index > at) out.push(text.slice(at, m.index));
    out.push(node);
    at = end;
  }
  if (at < text.length) out.push(text.slice(at));
  return out;
}

export function format(text, mention) {
  const out = [];
  text.split(/```(?:[a-z]*\n)?/).forEach((part, i, all) => {
    // Without a closing ``` the rest is ordinary text.
    if (i % 2 === 1 && i < all.length - 1) out.push(el("pre", {}, el("code", {}, part.replace(/\n$/, ""))));
    else if (part) out.push(...nodes(part, mention));
  });
  return out;
}
