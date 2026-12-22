"use strict";
// Phone profiles on the Users page. Uses $, el and confirmButton from users.js.
let phoneUser = null;

async function phonesAPI(method, path, body) {
  const r = await fetch("api/phones" + path, { method, headers: body ? { "Content-Type": "application/json" } : {}, body: body && JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

async function loadPhones() {
  let s;
  try { s = await phonesAPI("GET", ""); } catch (e) { $("mail-err").textContent = e.message; return; }
  const box = $("user-form").elements.phone;
  box.disabled = !s.ready || !s.mailReady;
  if (box.disabled) {
    box.checked = false;
    $("phone-new-fields").hidden = true;
    $("phone-new-help").textContent = s.ready ? "Set up the mail server at the bottom of the page first." : s.reason + ".";
  } else {
    $("phone-new-help").textContent = "Sets up the company certificate, the Wi-Fi and the VPN on the phone. The password is not in the email.";
  }
  $("phone-send").disabled = !s.mailReady;
  $("mail-test").hidden = !s.mailReady;
  $("mail-local").hidden = !s.localMail;
  const f = $("mail-form");
  if (s.mail.host) {
    for (const k of ["host", "port", "from"]) f.elements[k].value = s.mail[k];
    f.elements.username.value = s.mail.username || "";
    f.elements.password.placeholder = s.mail.username ? "unchanged" : "";
  }
}

function showPhone(title, ...content) {
  const box = $("phone-result");
  box.replaceChildren(el("h2", {}, title), ...content,
    el("div", { class: "actions" }, el("button", { class: "primary", onclick: () => { box.hidden = true; box.replaceChildren(); } }, "Close")));
  box.hidden = false;
  // The initial password, if shown, is above and must stay in view.
  if ($("secret").hidden) box.scrollIntoView({ block: "start" });
}

// Emails a profile and says how it went. The user is already created, so a
// failure is shown next to the password with what to do.
async function sendPhone(req) {
  showPhone("Phone profile", el("p", {}, `Sending to ${req.to} …`));
  try {
    const res = await phonesAPI("POST", "/profiles", req);
    showPhone("Phone profile sent", el("p", {}, `The profile and the instructions for ${res.uid} were sent to ${res.sentTo}. Hand over the password separately.`));
  } catch (e) {
    showPhone("Phone profile not sent", el("p", { class: "err" }, e.message),
      el("p", {}, `The user ${req.uid} exists. Try again with the button Phone in the list.`));
  }
}

function fileURL(f) {
  const bytes = Uint8Array.from(atob(f.data), (c) => c.charCodeAt(0));
  return URL.createObjectURL(new Blob([bytes], { type: f.type }));
}

function showProfile(res) {
  showPhone("Phone profile for " + res.uid,
    el("p", {}, "Shown only now. Move the files to the phone, for example with AirDrop or a cable."),
    el("p", { class: "actions" }, ...res.files.map((f) => el("a", { class: "button primary", href: fileURL(f), download: f.name }, "Download " + f.name))),
    res.qr ? el("p", {}, "The VPN can also be scanned in the WireGuard app:") : null,
    res.qr ? el("img", { src: res.qr, alt: "QR code with the VPN settings" }) : null,
    el("pre", { class: "instructions" }, res.instructions));
}

async function openPhone(u) {
  phoneUser = u;
  $("phone-title").textContent = "Phone for " + u.uid;
  $("phone-err").textContent = "";
  $("phone-form").reset();
  $("phone").hidden = false;
  $("phone").scrollIntoView({ block: "start" });
  await loadDevices();
}

async function loadDevices() {
  const list = $("phone-devices"), uid = phoneUser.uid;
  list.replaceChildren();
  try {
    const ds = await phonesAPI("GET", "/devices/" + encodeURIComponent(uid));
    if (!phoneUser || phoneUser.uid !== uid) return;
    list.replaceChildren(...ds.map((d) => el("li", {}, d.name + " ",
      confirmButton("Remove", async () => { await phonesAPI("DELETE", "/devices/" + encodeURIComponent(d.id)); await loadDevices(); }))));
    if (!ds.length) list.append(el("li", { class: "help" }, "No devices."));
  } catch (e) { $("phone-err").textContent = e.message; }
}

async function makePhone(email) {
  const f = $("phone-form"), to = f.elements.to.value.trim();
  $("phone-err").textContent = "";
  if (email && !to) { $("phone-err").textContent = "Enter the address the profile is sent to."; return; }
  const req = { uid: phoneUser.uid, platform: f.elements.platform.value, to: email ? to : "" };
  const buttons = [$("phone-send"), $("phone-here")], was = buttons.map((b) => b.disabled);
  buttons.forEach((b) => { b.disabled = true; });
  try {
    if (email) await sendPhone(req);
    else showProfile(await phonesAPI("POST", "/profiles", req));
    await loadDevices();
  } catch (e) { $("phone-err").textContent = e.message; }
  buttons.forEach((b, i) => { b.disabled = was[i]; });
}

async function saveMail(ev) {
  ev.preventDefault();
  const e = $("mail-form").elements;
  $("mail-err").textContent = $("mail-status").textContent = "";
  try {
    await phonesAPI("PUT", "/mail", { host: e.host.value.trim(), port: Number(e.port.value), from: e.from.value.trim(), username: e.username.value.trim(), password: e.password.value });
    e.password.value = "";
    $("mail-status").textContent = "Saved. Send a test email to check it.";
    await loadPhones();
  } catch (err) { $("mail-err").textContent = err.message; }
}

async function testMail(ev) {
  ev.preventDefault();
  const to = $("mail-test").elements.to.value.trim();
  $("mail-err").textContent = "";
  $("mail-status").textContent = "Sending …";
  try { await phonesAPI("POST", "/mail/test", { to }); $("mail-status").textContent = "Sent to " + to + "."; }
  catch (err) { $("mail-status").textContent = ""; $("mail-err").textContent = err.message; }
}

$("user-form").elements.phone.addEventListener("change", (e) => { $("phone-new-fields").hidden = !e.target.checked; });
$("phone-form").addEventListener("submit", (e) => { e.preventDefault(); makePhone(true); });
$("phone-here").addEventListener("click", () => makePhone(false));
$("phone-close").addEventListener("click", () => { $("phone").hidden = true; phoneUser = null; });
$("mail-form").addEventListener("submit", saveMail);
$("mail-test").addEventListener("submit", testMail);
loadPhones();
