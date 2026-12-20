"use strict";
const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

const labels = { "foretag.namn": "Företagets namn", "foretag.doman": "Företagets domän" };
const kinds = { security: "säkerhet", distribution: "distribution", m365: "M365-grupp", team: "team" };

function facts(dl, pairs) {
  dl.replaceChildren(...pairs.filter(([, v]) => v).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
}

function rows(table, list, cells, empty) {
  const body = table.tBodies[0];
  body.replaceChildren(...list.map((x) => el("tr", {}, ...cells(x).map((c) => el("td", {}, c)))));
  if (!list.length) body.append(el("tr", {}, el("td", { colspan: table.tHead.rows[0].cells.length, class: "help" }, empty)));
}

function render(s) {
  $("checklist").replaceChildren(...s.checklist.map((c) => el("li", {}, c)));
  $("content").hidden = !s.loaded;
  $("status").textContent = s.loaded ? "Paketet är inläst" : "Inget exportpaket är inläst";
  if (!s.loaded) return;
  const m = s.manifest;
  facts($("facts"), [["Skapat", new Date(m.created).toLocaleString("sv-SE")], ["Källor", (m.sources || []).join(", ")],
    ["Verktyg", m.tool ? "ec-export " + m.tool : ""], ["Gammal AD-domän", m.suggestions.adDomain], ["M365-tenant", m.suggestions.tenantDomain]]);
  $("warnings").replaceChildren(
    ...(s.netWarnings && s.netWarnings.length
      ? [el("h3", {}, "Nätet krockar med det gamla"), el("ul", {}, ...s.netWarnings.map((w) => el("li", { class: "err" }, w)))] : []),
    ...(m.warnings && m.warnings.length
      ? [el("h3", {}, "Varningar från exporten"), el("ul", {}, ...m.warnings.map((w) => el("li", {}, w)))] : []));
  facts($("answers"), [...Object.entries(labels).map(([id, l]) => [l, s.answers[id] || ""]), ["Nytt nät (från installationen)", s.subnet || ""]]);
  if (m.suggestions.subnet) $("answers").append(el("dt", {}, "Gamla nätet"), el("dd", {}, m.suggestions.subnet));

  $("users-sum").textContent = `${s.users} användare i paketet: ${s.importable} kan importeras, ${s.disabled} inaktiverade och ${s.system} inbyggda konton, tjänstekonton eller gäster som inte tas med.`;
  rows($("groups"), s.groups || [], (g) => [g.name, g.displayName || "", kinds[g.kind] || g.kind || "", String((g.members || []).length)], "Inga grupper.");

  $("dns-help").textContent = `Poster i zonen ${s.dnsDomain || "(okänd domän)"} som läggs in i den interna DNS:en när DNS-steget körs. Dirigentens egna poster och Microsoft 365 går före.`;
  rows($("dns"), s.dns || [], (r) => [r.name, r.type, r.value], "Inga poster att ta med.");
  rows($("dns-internal"), s.dnsInternal || [], (r) => [r.name, r.type, r.value], "Inga.");
  const zones = Object.entries(s.zones || {});
  $("zones").textContent = zones.length ? "Zoner i paketet: " + zones.map(([n, z]) => `${n} (${z.records} poster${z.reverse ? ", omvänd" : ""})`).join(", ") : "";

  rows($("dhcp"), s.dhcp || [], (d) => [`${d.subnet}${d.active ? "" : " (inaktivt)"}`, d.name,
    (d.reservations || []).map((r) => `${r.name} ${r.ip}`).join(", ")], "Ingen DHCP i paketet.");

  const comps = (s.computers || []).filter((c) => !c.disabled);
  const os = new Map();
  for (const c of comps) os.set(c.os || "(okänt)", (os.get(c.os || "(okänt)") || 0) + 1);
  rows($("os"), [...os].sort((a, b) => b[1] - a[1]), ([n, c]) => [n, String(c)], "Inga datorer i paketet.");
  const servers = comps.filter((c) => c.server).map((c) => c.name);
  $("servers").textContent = servers.length ? "Servrar: " + servers.join(", ") : "";

  $("m365-card").hidden = !(s.domains || []).length && !(s.licenses || []).length;
  facts($("m365"), [...(s.domains || []).map((d) => ["Domän", d.name + (d.verified ? " (verifierad)" : "")]),
    ...(s.licenses || []).map((l) => ["Licens " + l.sku, `${l.consumed} av ${l.enabled} används`])]);
}

async function load() {
  const r = await fetch("api/export");
  if (!r.ok) { $("status").textContent = "Kunde inte hämta paketet"; $("status").className = "conn down"; return; }
  render(await r.json());
}

$("upload").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("upload-err").textContent = "";
  const file = $("file").files[0];
  if (!file) return;
  const btn = ev.submitter; if (btn) btn.disabled = true;
  try {
    const r = await fetch("api/export", { method: "POST", body: file, headers: { "X-Losenfras": encodeURIComponent($("pass").value) } });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || r.statusText);
    $("pass").value = ""; $("file").value = "";
    render(data);
  } catch (e) { $("upload-err").textContent = e.message; }
  if (btn) btn.disabled = false;
});

let armed = false;
$("remove").addEventListener("click", async () => {
  if (!armed) { armed = true; $("remove").textContent = "Bekräfta"; return; }
  armed = false; $("remove").textContent = "Ta bort paketet";
  await fetch("api/export", { method: "DELETE" });
  await load();
});
$("remove").addEventListener("blur", () => { armed = false; $("remove").textContent = "Ta bort paketet"; });
load();
