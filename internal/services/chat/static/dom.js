// Small helpers for the page.
export const $ = (s, root = document) => root.querySelector(s);

export function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  Object.assign(e, props || {});
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

export async function call(method, path, body) {
  const opt = { method, headers: { "X-Requested-With": "chat" } };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  let r;
  try { r = await fetch(path, opt); } catch { throw new Error("No connection to the chat. Try again in a while."); }
  if (r.status === 401) { signIn(); throw new Error("You have been signed out."); }
  if (r.status === 204) return null;
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "The chat answered " + r.status + ".");
  return j;
}

export function signIn() {
  location.href = "/login?next=" + encodeURIComponent(location.pathname);
}
