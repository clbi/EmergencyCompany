// Small helpers for the page.
export const $ = (s, root = document) => root.querySelector(s);

export function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  Object.assign(e, props || {});
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

// button is a button whose text is a sign, with a label for screen readers.
export function button(sign, label, onclick) {
  const b = el("button", { type: "button", className: "ghost", title: label, onclick }, sign);
  b.setAttribute("aria-label", label);
  return b;
}

export class SignedOut extends Error {}

// call asks the webmail. Someone who has been signed out gets a SignedOut.
export async function call(method, path, params, body) {
  const opt = { method, headers: { "X-Requested-With": "webmail" } };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const q = params ? "?" + new URLSearchParams(params) : "";
  let r;
  try { r = await fetch(path + q, opt); } catch { throw new Error("No connection to the webmail. Try again in a while."); }
  if (r.status === 401) throw new SignedOut("You have been signed out.");
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "The webmail answered " + r.status + ".");
  return j;
}

export function size(n) {
  if (n < 1000) return n + " B";
  const [unit, by] = n < 1e6 ? ["kB", 1e3] : ["MB", 1e6];
  return (n / by).toLocaleString(undefined, { maximumFractionDigits: n / by < 10 ? 1 : 0 }) + " " + unit;
}

export const shown = (a) => a.name || a.email;
// written is an address as it is written in a field.
export const written = (a) => (a.name ? (/^[\p{L}\p{N} '-]+$/u.test(a.name) ? a.name : '"' + a.name.replace(/["\\]/g, "\\$&") + '"') + ` <${a.email}>` : a.email);

let hide;
// toast tells what was done, for a while.
export function toast(text, undo) {
  const t = $("#toast"), b = $("button", t);
  $("span", t).textContent = text;
  b.hidden = !undo;
  b.onclick = () => { t.hidden = true; undo(); };
  t.hidden = false;
  clearTimeout(hide);
  hide = setTimeout(() => { t.hidden = true; }, undo ? 8000 : 5000);
}

// ask shows a question and runs fn when the answer is yes. With a name it asks for one.
export function ask({ title, text = "", ok, name }, fn) {
  const d = $("#ask"), field = $("label", d), input = $("input", d), err = $(".err", d), yes = $("button[value=ok]", d);
  $("h2", d).textContent = title;
  $("p", d).textContent = text;
  yes.textContent = ok;
  err.textContent = "";
  field.hidden = name === undefined;
  input.required = name !== undefined;
  input.value = name ?? "";
  $("form", d).onsubmit = async (e) => {
    if (e.submitter?.value !== "ok") return;
    e.preventDefault();
    yes.disabled = true;
    try { await fn(input.value); d.close(); } catch (x) { err.textContent = x.message; }
    yes.disabled = false;
  };
  d.showModal();
}
