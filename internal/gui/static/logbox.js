"use strict";
// Log boxes on pages that redraw themselves every few seconds. Whoever is reading
// must keep their place, so the boxes are kept between redraws, and a log is only
// fetched again into a box that stands at its end.
const logBoxes = new Map();

// logBox returns the box for the log called key, the same one until closeLog.
function logBox(key) {
  if (!logBoxes.has(key)) {
    const box = document.createElement("pre");
    box.className = "log";
    box.textContent = "getting the log…";
    logBoxes.set(key, box);
  }
  return logBoxes.get(key);
}

function closeLog(key) { logBoxes.delete(key); }

// keepLogPlaces runs redraw. The browser scrolls a box to its start, and takes the
// focus from it, when it is moved in the page, even when it is the same box.
function keepLogPlaces(redraw) {
  const places = [...logBoxes.values()].filter((b) => b.isConnected).map((box) => [box, box.scrollTop]);
  const focused = document.activeElement;
  redraw();
  for (const [box, top] of places) {
    if (!box.isConnected) continue;
    box.scrollTop = top;
    if (box === focused) box.focus({ preventScroll: true });
  }
}

// fetchLog puts the log in the box and goes to its end. A log that someone has
// scrolled up in stays as it is until they go back to the end.
async function fetchLog(url, box) {
  const reading = () => box.dataset.loaded && box.scrollTop + box.clientHeight < box.scrollHeight - 8;
  if (box.isConnected && reading()) return;
  let text, loaded = "yes";
  try {
    const r = await fetch(url);
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.statusText);
    text = j.text.trim() || "(the log is empty)";
  } catch (e) {
    text = "Could not get the log: " + e.message;
    loaded = "";
  }
  // They may have scrolled up while the log was on its way.
  if (reading()) return;
  box.textContent = text;
  box.dataset.loaded = loaded;
  box.scrollTop = box.scrollHeight;
}
