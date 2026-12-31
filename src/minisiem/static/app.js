"use strict";
// Log text is untrusted. Everything is added with textContent, never as HTML.
const main = document.getElementById("main");
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (name === "class") node.className = value;
    else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value);
  }
  node.append(...children.filter(c => c !== null && c !== undefined).map(c => (c instanceof Node ? c : String(c))));
  return node;
}
const panel = (title, ...children) => el("section", {}, el("h2", {}, title), ...children);
const time = s => new Date(s * 1000).toISOString().slice(0, 19).replace("T", " ");
const words = s => s.replace(/_/g, " ");
const badge = s => el("span", { class: "sev " + s }, s);
const table = (heads, rows) => el("div", { class: "scroll" }, el("table", {},
  el("thead", {}, el("tr", {}, ...heads.map(h => el("th", {}, h)))), el("tbody", {}, ...rows)));
const cells = (...values) => el("tr", {}, ...values.map(v => el("td", {}, v)));
const ipLink = ip => ip ? el("a", { href: "#events?src_ip=" + encodeURIComponent(ip) }, ip) : "";

async function api(path, options = {}) {
  const response = await fetch("/api/" + path, { ...options, headers: { "X-MiniSIEM": "1", ...options.headers } });
  if (!response.ok) {
    let message = "The server answered " + response.status;
    try { const d = (await response.json()).detail; if (typeof d === "string") message = d; } catch { /* no JSON */ }
    throw new Error(message);
  }
  return response.json();
}
const send = (path, method, body) => api(path, { method, body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });

// ---- Overview
function chart(stats) {
  const W = 1160, H = 230, L = 46, B = 26, T = 8, NS = "http://www.w3.org/2000/svg", data = stats.buckets;
  const top = Math.max(...data.map(d => d.total)), step = (W - L) / data.length, scale = (H - B - T) / top;
  const svg = document.createElementNS(NS, "svg"), tip = el("div", { id: "tip", class: "note" }, "Point at a bar for exact numbers.");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Events over time. The same numbers are in the table below the chart.");
  const add = (tag, attrs, text) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (text !== undefined) n.textContent = text; svg.append(n); return n; };
  for (const v of [0, Math.round(top / 2), top]) {
    add("line", { x1: L, x2: W, y1: H - B - v * scale, y2: H - B - v * scale });
    add("text", { x: L - 8, y: H - B - v * scale + 4, "text-anchor": "end" }, v);
  }
  data.forEach((d, i) => {
    const x = L + i * step + 1, w = Math.max(1, step - 2), base = H - B, bad = d.failed * scale, ok = (d.total - d.failed) * scale;
    if (bad) add("rect", { x, width: w, y: base - bad, height: bad, class: "b" });
    if (ok) add("rect", { x, width: w, y: base - bad - ok - (bad ? 2 : 0), height: Math.max(1, ok), rx: 2, class: "a" });
    if (i % Math.ceil(data.length / 10) === 0) add("text", { x, y: H - 8 }, stats.step < 86400 ? time(d.time).slice(11, 16) : time(d.time).slice(5, 10));
    add("rect", { x: x - 1, width: step, y: T, height: H - B - T, class: "hit" }).addEventListener("pointerenter", () => {
      tip.textContent = `${time(d.time).slice(0, 16)} UTC: ${d.total} events, ${d.failed} failed or blocked`;
    });
  });
  const legend = el("div", { class: "legend" }, el("span", {}, el("i", { class: "a" }), "Successful or neutral"), el("span", {}, el("i", { class: "b" }), "Failed or blocked"));
  const details = el("details", {}, el("summary", { class: "note" }, "Show as table"),
    table(["Start (UTC)", "Events", "Failed or blocked"], data.map(d => cells(time(d.time), d.total, d.failed))));
  return [legend, svg, tip, details];
}
async function overview() {
  const [stats, incidents] = await Promise.all([api("stats"), api("incidents")]);
  if (!stats.events) return [panel("No logs yet", el("p", {}, "Load a log file to start, or run "), el("code", {}, "minisiem demo"), el("p", {}, el("a", { class: "btn", href: "#import" }, "Import a log")))];
  const open = incidents.filter(i => i.status !== "closed");
  const tile = (value, label) => el("section", {}, el("b", {}, value.toLocaleString("en")), el("span", { class: "note" }, label));
  return [
    el("div", { class: "tiles" }, tile(open.length, "incidents to handle"), tile(open.filter(i => i.severity === "critical").length, "critical"),
      tile(stats.failed_logins, "failed logins"), tile(stats.events, "events"), tile(stats.suppressed, "alerts hidden by exceptions")),
    panel("Handle first", open.length ? incidentTable(open.slice(0, 5)) : el("p", {}, "Every incident is closed.")),
    panel("Events over time", ...chart(stats)),
    el("div", { class: "cols" },
      panel("Most failed logins", table(["Address", "Failures", "Accounts tried"], stats.top_failed.map(t => cells(ipLink(t.src_ip), t.failures, t.users)))),
      panel("Events by source", table(["Source", "Events"], Object.entries(stats.by_source).map(([k, v]) => cells(el("a", { href: "#events?source=" + k }, k), v.toLocaleString("en")))))),
  ];
}

// ---- Incidents
const incidentTable = list => table(["Severity", "Score", "Incident", "Alerts", "First activity (UTC)", "Status"], list.map(i =>
  cells(badge(i.severity), i.score, el("a", { href: "#incident/" + i.id }, `#${i.id} ${i.title}`), i.alerts, el("span", { class: "time" }, time(i.first)), words(i.verdict || i.status))));
async function incidentList() {
  const list = await api("incidents");
  return [panel("Incidents", list.length ? incidentTable(list) : el("p", {}, "No incidents. Either nothing happened, or no rule covers it."))];
}
// Shorten runs of similar events, but let the analyst open them.
function timelineRows(events) {
  const kind = e => [e.source, e.action, e.outcome, e.src_ip, e.evidence].join("|"), rows = [];
  const row = e => el("tr", { class: e.evidence ? "" : "context" }, el("td", { class: "time" }, time(e.time).slice(5)), el("td", {}, e.evidence ? "Evidence" : "Context"),
    el("td", {}, `${words(e.action)} ${e.outcome}`), el("td", {}, e.user || ""), el("td", {}, ipLink(e.src_ip)), el("td", { class: "raw" }, e.raw));
  for (let i = 0; i < events.length;) {
    let end = i;
    while (end < events.length && kind(events[end]) === kind(events[i])) end++;
    const run = events.slice(i, end).map(row);
    if (run.length <= 4) { rows.push(...run); i = end; continue; }
    rows.push(...run.slice(0, 2));
    if (run.length > 2) {
      const more = el("tr", { class: "more" }, el("td", { colspan: 6 }, el("button", { class: "link", onclick: () => more.replaceWith(...run.slice(2)) }, `Show ${run.length - 2} similar events`)));
      rows.push(more);
    }
    i = end;
  }
  return rows;
}
async function incident(id) {
  const i = await api("incidents/" + id), message = el("p", { class: "error", role: "alert" });
  const act = job => async event => { event.preventDefault(); try { await job(); show(); } catch (e) { message.textContent = e.message; } };
  const status = (s, v, label, cls) => el("button", { class: cls, onclick: act(() => send("incidents/" + id, "PATCH", { status: s, verdict: v })) }, label);
  const actions = i.status === "closed" ? [status("open", "", "Reopen", "alt")] : [
    i.status === "open" ? status("investigating", "", "Start investigating", "") : null,
    status("closed", "true_positive", "Close: real attack", i.status === "open" ? "alt" : ""), status("closed", "false_positive", "Close: false alarm", "alt")];
  const text = el("textarea", { maxlength: 2000, required: "", placeholder: "What did you check, and what did you find?" });
  return [
    el("p", {}, el("a", { href: "#incidents" }, "All incidents")),
    panel(`#${i.id} ${i.title}`,
      el("div", { class: "row" }, badge(i.severity), el("span", {}, `Score ${i.score} of 100`), el("span", {}, "Status: " + words(i.verdict || i.status))),
      el("dl", {}, el("dt", {}, "Period (UTC)"), el("dd", {}, `${time(i.first)} to ${time(i.last)}`), el("dt", {}, "Addresses"), el("dd", {}, i.addresses.join(", ") || "none"),
        el("dt", {}, "Accounts"), el("dd", {}, i.accounts.join(", ") || "none"), el("dt", {}, "Attack stages"), el("dd", {}, i.tactics.join(", "))),
      el("div", { class: "row" }, ...actions, el("a", { class: "btn alt", href: `/api/incidents/${id}/report.md` }, "Download report")), message),
    panel("What was detected", table(["Severity", "Finding", "ATT&CK", "Detail", "What to do"], i.alerts.map(a => cells(badge(a.severity), a.name, a.technique, a.summary, a.advice)))),
    panel("Timeline", el("p", { class: "note" }, "Evidence triggered a rule. Context shows what the same addresses and accounts did up to 30 minutes before and after."),
      i.timeline_total > i.timeline.length ? el("p", { class: "note" }, `First ${i.timeline.length} of ${i.timeline_total} events.`) : null,
      table(["Time (UTC)", "Type", "Event", "Account", "Address", "Log line"], timelineRows(i.timeline))),
    panel("Notes", ...i.notes.map(n => el("p", {}, el("span", { class: "note" }, `${time(n.time)} UTC, ${n.author}: `), n.text)),
      el("form", { onsubmit: act(() => send(`incidents/${id}/notes`, "POST", { text: text.value.trim() })) }, el("label", { class: "wide" }, "Add a note", text), el("button", {}, "Save note"))),
  ];
}

// ---- Events
const PAGE = 50;
async function events(query) {
  const params = new URLSearchParams(query), offset = Number(params.get("offset")) || 0;
  params.set("limit", PAGE);
  const result = await api("events?" + params);
  const input = (name, label) => el("label", {}, label, el("input", { name, value: params.get(name) || "" }));
  const select = (name, label, options) => {
    const s = el("select", { name }, el("option", { value: "" }, "Any"), ...options.map(o => el("option", { value: o }, words(o))));
    s.value = params.get(name) || "";
    return el("label", {}, label, s);
  };
  const go = change => { const p = new URLSearchParams(params); p.delete("limit"); for (const k in change) p.set(k, change[k]); location.hash = "events?" + p; };
  const form = el("form", { onsubmit: e => { e.preventDefault(); location.hash = "events?" + new URLSearchParams([...new FormData(form)].filter(([, v]) => v.trim())); } },
    input("q", "Text in the log line"), input("src_ip", "Address"), input("user", "Account"), select("source", "Source", ["auth", "firewall", "web", "windows"]),
    select("action", "Action", ["login", "sudo", "account_created", "connection", "web_request", "log_cleared", "other"]), select("outcome", "Outcome", ["success", "failure", "blocked"]),
    el("button", {}, "Search"), el("a", { class: "btn alt", href: "#events" }, "Clear"));
  const button = (label, to, off) => { const b = el("button", { class: "alt", onclick: () => go({ offset: to }) }, label); b.disabled = off; return b; };
  return [panel("Search events", form, el("p", { class: "note" }, `${result.total.toLocaleString("en")} events, newest first`),
    result.events.length ? table(["Time (UTC)", "Host", "Event", "Account", "Address", "Log line"], result.events.map(e => el("tr", {}, el("td", { class: "time" }, time(e.time)), el("td", {}, e.host),
      el("td", {}, `${words(e.action)} ${e.outcome}`), el("td", {}, e.user || ""), el("td", {}, ipLink(e.src_ip)), el("td", { class: "raw" }, e.raw)))) : el("p", {}, "Nothing matches. Remove a filter and search again."),
    el("div", { class: "row" }, button("Newer", Math.max(0, offset - PAGE), offset === 0), button("Older", offset + PAGE, offset + PAGE >= result.total)))];
}

// ---- Import
function importer() {
  const file = el("input", { type: "file", required: "" }), host = el("input", { value: "web01", pattern: "[\\w.\\-]+" }), out = el("div", { role: "status" });
  const kind = el("select", {}, ...["auto", "auth", "firewall", "web", "windows"].map(k => el("option", { value: k }, k === "auto" ? "Detect automatically" : k)));
  const form = el("form", { onsubmit: async e => {
    e.preventDefault(); out.replaceChildren("Reading the log...");
    try {
      const r = await api("ingest?" + new URLSearchParams({ kind: kind.value, host: host.value }), { method: "POST", body: file.files[0] });
      out.replaceChildren(el("p", {}, `${r.read} events read, ${r.added} new, ${r.skipped} lines not understood. There are now ${r.incidents} incidents.`), ...r.skipped_examples.map(s => el("p", { class: "raw" }, s)), el("a", { class: "btn", href: "#incidents" }, "Open incidents"));
    } catch (error) { out.replaceChildren(el("p", { class: "error" }, error.message)); }
  } }, el("label", {}, "Log file, up to 20 MB", file), el("label", {}, "Type", kind), el("label", {}, "Host (web logs only)", host), el("button", {}, "Import"));
  return [panel("Import a log", el("p", { class: "note" }, "Supported: Linux auth.log, UFW firewall log, web access log (combined format) and Windows security events as JSON lines. Loading the same file twice adds nothing."), form, out)];
}

let turn = 0;
async function show() {
  const [path, query = ""] = (location.hash.slice(1) || "overview").split("?"), [page, id] = path.split("/"), mine = ++turn;
  document.querySelectorAll("nav a").forEach(a => a.hash.slice(1) === page || (page === "incident" && a.hash === "#incidents") ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  let content;
  try {
    content = page === "incidents" ? await incidentList() : page === "incident" ? await incident(encodeURIComponent(id)) : page === "events" ? await events(query) : page === "import" ? importer() : await overview();
  } catch (error) { content = [panel("This page could not be loaded", el("p", { class: "error" }, error.message))]; }
  if (mine === turn) main.replaceChildren(...content); // ignore an older, slower request
}
addEventListener("hashchange", () => { show(); scrollTo(0, 0); });
show();
