"use strict";
// The kiosk shows one page at a time in full screen, without tabs or an address
// bar. This leads back to the conductor from every other page: the button that
// back.js puts on the page, Alt+Home, and a page of our own when one does not open.

const conductor = "http://localhost:8080/";
const isConductor = (tab) => (tab.url || tab.pendingUrl || "").startsWith(conductor);

// back shows the conductor and closes the other pages, which could not be
// reached again anyway. The conductor's own page is left as it was.
async function back() {
  const tabs = await chrome.tabs.query({});
  const home = tabs.find(isConductor);
  if (home) {
    await chrome.tabs.update(home.id, { active: true });
    await chrome.windows.update(home.windowId, { focused: true });
  } else {
    await chrome.tabs.create({ url: conductor });
  }
  await chrome.tabs.remove(tabs.filter((t) => !isConductor(t)).map((t) => t.id));
}

// The first page opens before the extension is ready, so it gets the script here.
async function start() {
  for (const tab of await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] })) {
    chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["back.js"] }).catch(() => {});
  }
}
start();

chrome.commands.onCommand.addListener((command) => { if (command === "back") back(); });
chrome.runtime.onMessage.addListener((message) => { if (message === "back") back(); });

// The browser's own error pages cannot have a button, so ours is shown instead.
// Certificate warnings are left alone, since they let the technician go on.
chrome.webNavigation.onErrorOccurred.addListener((d) => {
  if (d.frameId !== 0 || d.url.startsWith(conductor) || !/^https?:/.test(d.url)) return;
  if (d.error === "net::ERR_ABORTED" || d.error.startsWith("net::ERR_CERT_")) return;
  const q = new URLSearchParams({ url: d.url, error: d.error });
  chrome.tabs.update(d.tabId, { url: chrome.runtime.getURL("failed.html") + "?" + q });
});

// "Back to safety" on a certificate warning ends on the browser's empty start page.
chrome.tabs.onUpdated.addListener((id, change) => {
  if (/^chrome:\/\/(newtab|new-tab-page)/.test(change.url || "")) back();
});
