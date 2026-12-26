// Notifications: shown by the service worker (sw.js), which is told by this
// page while it is open and otherwise by the server, through the push service
// of the browser's vendor.
import { $, call } from "./dom.js";

const supported = "serviceWorker" in navigator && "Notification" in window;
// An iPhone only has notifications for pages on the home screen.
const iPhone = /iPhone|iPad/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);

let uid = "";
let worker = null; // a promise of the service worker's registration
let trouble = ""; // why notifications do not arrive when the chat is closed

// The choice is kept with the user name, so that it is not taken over by the
// next person who signs in here.
const choice = () => localStorage.getItem("notify");
const on = () => supported && choice() === "on:" + uid && Notification.permission === "granted";

function bytes(base64url) {
  return Uint8Array.from(atob(base64url.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}

// subscribe asks the browser for an address to push to, and gives it to the
// server. It is done each time the chat opens, since both can have lost it.
async function subscribe() {
  trouble = "";
  try {
    const reg = await worker;
    const { key } = await call("GET", "/api/push");
    if (!key || !reg.pushManager) throw new Error(key ? "This browser cannot." : "The server is not set up for it.");
    await navigator.serviceWorker.ready;
    const want = bytes(key);
    let sub = await reg.pushManager.getSubscription();
    const has = sub?.options?.applicationServerKey;
    if (has && String(new Uint8Array(has)) !== String(want)) {
      await sub.unsubscribe();
      sub = null;
    }
    sub ??= await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: want });
    await call("PUT", "/api/push", sub);
  } catch (e) { trouble = e.message; }
}

async function turnOn() {
  // This must come first: the browser only asks right after a press.
  if (await Notification.requestPermission() !== "granted") {
    throw new Error("The browser does not allow notifications from the chat. Change it in the browser's settings for this page.");
  }
  localStorage.setItem("notify", "on:" + uid);
  $("#ask").hidden = true;
  await subscribe();
}

export async function turnOff() {
  const was = on();
  localStorage.removeItem("notify");
  if (!was) return;
  await call("DELETE", "/api/push").catch(() => {});
  const reg = await worker;
  await (await reg.pushManager?.getSubscription())?.unsubscribe();
  for (const n of await reg.getNotifications()) n.close();
}

// start is called when the page knows who is signed in. go opens a channel at
// a message, when a notification is pressed.
export function start(me, go) {
  if (uid) return;
  uid = me;
  if (supported) {
    worker = navigator.serviceWorker.register("/sw.js");
    worker.catch((e) => { trouble = e.message; });
    navigator.serviceWorker.addEventListener("message", (e) => go(e.data.channel, e.data.message));
    if (on()) subscribe();
  }
  const undecided = choice() !== "no" && choice() !== "on:" + uid;
  $("#ask").hidden = !undecided || !(supported ? Notification.permission !== "denied" : iPhone);
  $("#ask-on").textContent = supported ? "Turn on" : "Show me how";
}

// tell shows a notification for a message, if notifications are on.
export async function tell(channel, message, title, body) {
  if (!on()) return;
  const reg = await worker;
  reg.active?.postMessage({ channel, message, title, body: body.length > 200 ? body.slice(0, 200) + "…" : body });
}

// tidy removes the notifications about what has been read.
export async function tidy(channels) {
  if (!on()) return;
  const reg = await worker;
  for (const n of await reg.getNotifications()) {
    const c = channels.get(n.data?.channel);
    if (c && c.lastRead >= n.data.message) n.close();
  }
}

function render() {
  const d = $("#notifications");
  $(".state", d).textContent = !supported
    ? iPhone ? "On an iPhone or iPad the chat has to be on the home screen. In Safari, press Share and then Add to Home Screen. Open the chat from there and turn on notifications." : "This browser has no notifications."
    : !on() ? "Notifications are off in this browser."
    : trouble ? "Notifications are on while the chat is open, but not when it is closed: " + trouble
    : "Notifications are on in this browser, also when the chat is closed.";
  $("[value=on]", d).hidden = !supported || on();
  $("[value=off]", d).hidden = !on();
  $("[value=test]", d).hidden = !on() || !!trouble;
}

export function dialog() {
  const d = $("#notifications"), err = $(".err", d), ok = $(".done", d);
  err.textContent = ok.textContent = "";
  render();
  $("form", d).onsubmit = async (e) => {
    e.preventDefault();
    const v = e.submitter?.value || "cancel";
    if (v === "cancel") return d.close();
    err.textContent = ok.textContent = "";
    e.submitter.disabled = true;
    try {
      if (v === "on") await turnOn();
      if (v === "off") { await turnOff(); localStorage.setItem("notify", "no"); }
      if (v === "test") { await call("POST", "/api/push/test", {}); ok.textContent = "A notification has been sent. It should appear within a few seconds."; }
    } catch (x) { err.textContent = x.message; }
    e.submitter.disabled = false;
    render();
  };
  d.showModal();
}

$("#notify").onclick = dialog;
$("#ask-on").onclick = async () => {
  if (!supported) return dialog();
  try { await turnOn(); if (trouble) dialog(); } catch (e) { dialog(); $("#notifications .err").textContent = e.message; }
};
$("#ask-no").onclick = () => { localStorage.setItem("notify", "no"); $("#ask").hidden = true; };
