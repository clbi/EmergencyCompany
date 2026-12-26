"use strict";
// Change proposals and git access on the Environment page. $, el, getJSON and
// when are in miljo.js, which also shows the rest of the page.
{
  let shown = null; // the proposal that is open on the page
  let editing = null; // {number, base}: number is null for a new one

  async function send(method, url, body) {
    const r = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
    const answer = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(answer.error || r.statusText);
    return answer;
  }

  // sentence makes the conductor's error into a message.
  const sentence = (e) => {
    const s = e.message.replace(/^not possible: /, "");
    return s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : ".");
  };

  function showError(id, e) {
    $(id).textContent = e ? sentence(e) : "";
    $(id).hidden = !e;
  }

  const states = { merged: "Merged", closed: "Closed without merging" };

  function stateOf(p) {
    if (p.state !== "open") return el("span", { class: "help" }, states[p.state] + " by " + p.closedBy);
    return p.review.ok ? el("span", { class: "verdict ok" }, "Ready to merge") : el("span", { class: "verdict failed" }, "Cannot be merged");
  }

  const list = (items) => el("ul", {}, ...items.map((x) => el("li", {}, x)));

  function reviewBox(g) {
    const box = el("div", { class: "review" + (g.ok ? "" : " refused") });
    box.append(el("p", { class: "verdict " + (g.ok ? "ok" : "failed") }, g.ok ? "The conductor has checked the file" : "This cannot be merged"));
    if (!g.ok) box.append(el("p", {}, g.description + (g.problems.length ? ":" : ".")));
    if (g.problems.length) box.append(list(g.problems));
    if (g.ok && !g.changes.length) box.append(el("p", {}, "Nothing changes in the environment."));
    if (g.ok && g.changes.length) box.append(el("p", {}, "Changes:"), list(g.changes));
    if (g.ok && g.changes.length) box.append(...(g.steps.length ? [el("p", {}, "Runs again when it is merged:"), list(g.steps)] : [el("p", {}, "No steps need to run again.")]));
    for (const n of g.notes) box.append(el("p", { class: "help" }, n));
    return box;
  }

  function diffBox(text) {
    const pre = el("pre", { class: "log diff" });
    // The first lines are git's own about the file.
    const lines = text.split("\n");
    const from = lines.findIndex((l) => l.startsWith("@@"));
    for (const l of lines.slice(Math.max(from, 0))) {
      const kind = l.startsWith("@@") ? "hunk" : l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : null;
      pre.append(el("span", { class: kind }, l + "\n"));
    }
    return pre;
  }

  function button(text, cls, fn) {
    const b = el("button", { type: "button", class: cls }, text);
    b.addEventListener("click", async () => {
      b.disabled = true;
      showError("proposal-err", null);
      try { await fn(); } catch (e) { showError("proposal-err", e); }
      b.disabled = false;
    });
    return b;
  }

  function setAddress(n) {
    const u = new URL(location.href);
    if (n) u.searchParams.set("proposal", n); else u.searchParams.delete("proposal");
    history.replaceState(null, "", u);
  }

  function showProposal(p) {
    shown = p;
    const box = $("proposal");
    const text = el("textarea", { class: "wide plain", rows: 3, maxlength: 10000, "aria-label": "Comment" });
    const url = "api/miljo/proposals/" + p.number;
    const act = async (method, path, body) => { showProposal(await send(method, url + path, body)); loadProposals(); };
    const comment = button("Comment", null, async () => { await act("POST", "/comments", { text: text.value }); });
    const actions = el("div", { class: "actions" });
    if (p.state === "open") {
      const merge = button("Merge", "primary", async () => {
        if (!confirm("Merge #" + p.number + " (" + p.title + ")? The environment is changed at once.")) return;
        await act("POST", "/merge", { head: p.head });
        load();
      });
      merge.disabled = !p.review.ok || !p.review.changes.length;
      actions.append(merge, button("Change the file", null, async () => edit(p)),
        button("Close without merging", "danger", async () => {
          if (confirm("Close #" + p.number + " without merging it?")) await act("POST", "/close");
        }));
    }
    actions.append(button("Hide", null, async () => { box.hidden = true; shown = null; setAddress(null); }));
    box.replaceChildren(
      el("h2", {}, "#" + p.number + " " + p.title),
      el("p", { class: "help" }, "By " + p.author + ", " + when(p.created) + ", in the branch " + p.branch + "." +
        (p.state === "open" ? "" : " " + states[p.state] + " by " + p.closedBy + ", " + when(p.closed) + ".")));
    if (p.description) box.append(el("p", { class: "text" }, p.description));
    if (p.review) box.append(reviewBox(p.review));
    box.append(el("p", { class: "err", id: "proposal-err", role: "alert", hidden: "" }), actions, el("h3", {}, "What changes in the file"),
      p.diff ? diffBox(p.diff) : el("p", { class: "help" }, "Nothing in company.yaml."), el("h3", {}, "Comments"));
    for (const c of p.comments) box.append(el("div", { class: "comment" }, el("p", { class: "help" }, c.by + ", " + when(c.at)), el("div", { class: "text" }, c.text)));
    box.append(text, el("p", { class: "actions" }, comment));
    box.hidden = false;
    setAddress(p.number);
  }

  async function open(n) {
    try {
      showProposal(await getJSON("api/miljo/proposals/" + n));
      $("proposal").scrollIntoView({ block: "start" });
      $("proposal").focus({ preventScroll: true });
    } catch (e) {
      $("status").textContent = "Could not show the proposal: " + e.message;
    }
  }

  async function loadProposals() {
    const all = await getJSON("api/miljo/proposals");
    const rows = all.map((p) => el("tr", {},
      el("td", {}, String(p.number)),
      el("td", {}, el("a", { href: "miljo.html?proposal=" + p.number, onclick: (ev) => {
        if (ev.ctrlKey || ev.metaKey || ev.shiftKey) return;
        ev.preventDefault();
        open(p.number);
      } }, p.title)),
      el("td", {}, p.author),
      el("td", {}, stateOf(p))));
    $("proposals").tBodies[0].replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colspan: 4, class: "help" }, "No proposals yet."))]));
    // Someone has pushed a new version, or merged it.
    const now = shown && all.find((p) => p.number === shown.number);
    if (now && (now.head !== shown.head || now.state !== shown.state) && !$("proposal").querySelector("textarea").value) {
      showProposal(await getJSON("api/miljo/proposals/" + shown.number));
    }
  }

  async function edit(p) {
    const main = p ? null : await getJSON("api/miljo");
    if (main && !main.head) throw new Error("The environment repo is empty so far. Wait until the plan has run its first steps.");
    editing = p ? { number: p.number, base: p.head } : { number: null, base: main.head };
    $("editor-title").textContent = p ? "Change the file in #" + p.number : "Propose a change";
    $("p-save").textContent = p ? "Save the new version" : "Create proposal";
    for (const x of document.querySelectorAll("#editor [data-new]")) x.hidden = !!p;
    $("p-title").required = !p;
    $("p-title").value = $("p-text").value = "";
    $("p-file").value = p ? p.file || "" : main.fil;
    $("p-check").replaceChildren();
    showError("p-err", null);
    $("editor").hidden = false;
    $("editor").scrollIntoView({ block: "start" });
    $(p ? "p-file" : "p-title").focus({ preventScroll: true });
  }

  const request = () => ({ title: $("p-title").value, description: $("p-text").value, file: $("p-file").value, base: editing.base });

  $("propose").addEventListener("click", () => edit(null).catch((e) => { $("status").textContent = e.message; }));
  $("p-cancel").addEventListener("click", () => { $("editor").hidden = true; });
  $("p-try").addEventListener("click", async () => {
    showError("p-err", null);
    try { $("p-check").replaceChildren(reviewBox(await send("POST", "api/miljo/proposals/check", request()))); } catch (e) { showError("p-err", e); }
  });
  $("editor-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    showError("p-err", null);
    $("p-save").disabled = true;
    try {
      const p = editing.number ? await send("PUT", "api/miljo/proposals/" + editing.number, request()) : await send("POST", "api/miljo/proposals", request());
      $("editor").hidden = true;
      showProposal(p);
      $("proposal").scrollIntoView({ block: "start" });
      loadProposals();
    } catch (e) {
      showError("p-err", e);
    }
    $("p-save").disabled = false;
  });

  async function loadKeys() {
    const k = await getJSON("api/miljo/keys");
    const user = k.canCreate ? k.user + "@" : "";
    $("git").replaceChildren(k.url
      ? el("pre", { class: "log" }, "git clone " + k.url.replace("https://", "https://" + user))
      : el("p", {}, "This works when the step “Git server for the environment repo” is done on the Plan page."));
    if (k.url && !k.canCreate) $("git").append(el("p", { class: "help" }, "Sign in to the conductor with your own account to create an access key. The code from the screen belongs to nobody."));
    $("key-form").hidden = !k.url || !k.canCreate;
    $("keys").hidden = !k.keys.length;
    $("keys").tBodies[0].replaceChildren(...k.keys.map((x) => {
      const b = el("button", { type: "button", class: "danger" }, "Remove");
      b.addEventListener("click", async () => {
        if (!confirm("Remove the key " + x.name + "? git stops working where it is used.")) return;
        try { await send("DELETE", "api/miljo/keys/" + x.id); await loadKeys(); } catch (e) { showError("key-err", e); }
      });
      return el("tr", {}, el("td", {}, x.name), el("td", {}, x.user), el("td", {}, x.used ? when(x.used) : "Never"), el("td", {}, when(x.expires)), el("td", { class: "actions" }, b));
    }));
  }

  $("key-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    showError("key-err", null);
    try {
      const made = await send("POST", "api/miljo/keys", { name: $("key-name").value });
      $("key-name").value = "";
      $("new-key").replaceChildren(el("div", { class: "secret" }, el("p", {}, "The key " + made.entry.name + ". It is shown only now:"), el("div", { class: "pw" }, made.key)));
      await loadKeys();
    } catch (e) {
      showError("key-err", e);
    }
  });

  loadProposals().catch((e) => { $("status").textContent = "Could not get the proposals: " + e.message; });
  loadKeys().catch((e) => showError("key-err", e));
  setInterval(() => loadProposals().catch(() => {}), 15000);
  const asked = Number(new URLSearchParams(location.search).get("proposal"));
  if (asked) open(asked);
}
