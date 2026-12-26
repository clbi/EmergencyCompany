// Files: choosing and uploading them, and showing them in messages.
import { $, el, call, signIn } from "./dom.js";

const maxSize = 100 * 2 ** 20, maxFiles = 10;

export function size(n) {
  if (n < 1000) return n + " B";
  const [unit, by] = n < 1e6 ? ["kB", 1e3] : ["MB", 1e6];
  return (n / by).toLocaleString(undefined, { maximumFractionDigits: n / by < 10 ? 1 : 0 }) + " " + unit;
}

const address = (f) => "/files/" + encodeURIComponent(f.id);

// view shows a picture in full size.
function view(f) {
  const d = $("#picture");
  $("img", d).src = address(f);
  $("img", d).alt = f.name;
  $(".name", d).textContent = f.name;
  $("a", d).href = address(f) + "?download";
  $("a", d).download = f.name;
  d.showModal();
}

function card(f) {
  return el("a", { className: "file", href: address(f) + "?download", download: f.name, title: "Download " + f.name },
    el("span", {}, f.name), el("small", {}, size(f.size)));
}

function picture(f) {
  const img = el("img", { src: address(f), alt: f.name, loading: "lazy", draggable: false });
  if (f.width && f.height) {
    // The room is kept while the picture is fetched, so that nothing jumps.
    const scale = Math.min(1, 384 / f.width, 288 / f.height);
    img.width = Math.max(1, Math.round(f.width * scale));
    img.height = Math.max(1, Math.round(f.height * scale));
  }
  const b = el("button", { type: "button", className: "picture", title: f.name, onclick: () => view(f) }, img);
  img.onerror = () => b.replaceWith(card(f));
  return b;
}

// attached are the files of a message.
export const attached = (files) => el("div", { className: "files" }, ...files.map((f) => (f.image ? picture(f) : card(f))));

// measure gives the size of a picture as it is shown, or nothing.
async function measure(file) {
  if (!/^image\/(png|jpeg|gif|webp)$/.test(file.type)) return {};
  try {
    const b = await createImageBitmap(file);
    const s = { width: b.width, height: b.height };
    b.close();
    return s;
  } catch { return {}; }
}

function send(u, channel, onprogress) {
  return new Promise((resolve, reject) => {
    const x = u.request = new XMLHttpRequest();
    x.open("POST", "/api/files?" + new URLSearchParams({ channel, name: u.file.name, ...u.measured }));
    x.setRequestHeader("X-Requested-With", "chat");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = (e) => onprogress(e.loaded / e.total);
    x.onerror = () => reject(new Error("the connection was lost"));
    x.onload = () => {
      if (x.status === 401) signIn();
      let j = {};
      try { j = JSON.parse(x.responseText); } catch { /* not from the chat */ }
      if (x.status === 201) resolve(j);
      else reject(new Error(j.error || "the chat answered " + x.status));
    };
    x.send(u.file);
  });
}

// uploads keeps the files that are about to be sent in each channel, and shows
// those of the open one in box. changed is called when there are other files.
export function uploads(box, channel, changed) {
  const all = new Map(); // channel -> uploads
  const of = (id) => all.get(id) || [];

  function render() {
    const id = channel();
    box.hidden = !of(id).length;
    box.replaceChildren(...of(id).map((u) => {
      const drop = el("button", { type: "button", className: "ghost", onclick: () => remove(id, u) }, "×");
      drop.setAttribute("aria-label", "Remove " + u.file.name);
      u.bar = el("progress", { max: 1, value: u.part });
      u.bar.setAttribute("aria-label", "Uploading " + u.file.name);
      return el("li", {}, u.done?.image ? el("img", { src: address(u.done), alt: "" }) : null,
        el("span", {}, u.file.name, " ", el("small", { className: u.error ? "err" : "" }, u.error || size(u.file.size))),
        u.done || u.error ? null : u.bar,
        u.error && u.file.size <= maxSize ? el("button", { type: "button", className: "ghost", onclick: () => start(id, u) }, "Try again") : null, drop);
    }));
    changed();
  }

  function remove(id, u) {
    all.set(id, of(id).filter((o) => o !== u));
    u.gone = true;
    u.request?.abort();
    if (u.done) call("DELETE", "/api/files/" + encodeURIComponent(u.done.id)).catch(() => {});
    render();
  }

  async function start(id, u) {
    u.error = "";
    u.part = 0;
    render();
    try {
      u.measured ??= await measure(u.file);
      if (u.gone) return;
      u.done = await send(u, id, (part) => { u.part = part; u.bar.value = part; });
    } catch (e) { u.error = "Not uploaded: " + e.message; }
    render();
  }

  return {
    render,
    add(files) {
      const id = channel(), list = of(id);
      all.set(id, list);
      for (const file of files) {
        const u = { file, part: 0, error: "" };
        if (list.length >= maxFiles) u.error = `Not uploaded: a message can have at most ${maxFiles} files`;
        else if (file.size > maxSize) u.error = "Not uploaded: the file is larger than 100 MB";
        list.push(u);
        if (!u.error) start(id, u);
      }
      render();
    },
    // problem says why the message cannot be sent yet, if so.
    problem(id) {
      if (of(id).some((u) => u.error)) return "A file could not be uploaded. Remove it or try again.";
      if (of(id).some((u) => !u.done)) return "The files are still being uploaded.";
      return "";
    },
    ids: (id) => of(id).map((u) => u.done.id),
    sent(id) { all.delete(id); render(); },
  };
}
