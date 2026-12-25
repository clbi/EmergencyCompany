"use strict";
const q = new URLSearchParams(location.search);
const url = q.get("url") || "";
document.getElementById("url").textContent = url;
document.getElementById("error").textContent = q.get("error") || "";
document.getElementById("back").addEventListener("click", () => chrome.runtime.sendMessage("back"));
document.getElementById("again").addEventListener("click", () => { if (/^https?:/.test(url)) location.replace(url); });
