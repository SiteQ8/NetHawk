"""A local web GUI and JSON API for NetHawk, served by the standard library.

Run `nethawk serve` and open the printed address. Drop a capture into the page
and it is analyzed locally and rendered as an interactive dashboard: summary,
host risk, reconstructed incidents with timelines, a searchable findings list,
a flows explorer, and traffic statistics.

There is no framework and no external resource. The page is one document with
inline styles and vanilla JavaScript. The API endpoint POST /api/analyze takes
a raw capture body and returns the same structured result as the json report.
"""
from __future__ import annotations

import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from . import __version__
from .analyzer import analyze_bytes
from .detect import Config

MAX_UPLOAD = 300 * 1024 * 1024  # 300 MB safety cap

_CSS = """
:root {
  color-scheme: dark;
  --bg: #10251f; --raised: #17312a; --well: #0b1b16; --line: #2b4a41; --edge: #5b8577;
  --text: #f1f5f2; --dim: #aec2ba; --accent: #ffd166; --on-accent: #14261f;
  --critical: #ff8274; --high: #ffa27e; --medium: #f1d793; --low: #8fd2be; --good: #a5deb0; --cool: #a9cdf0;
  --face: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

* { box-sizing: border-box; }
html, body { margin: 0; overflow-x: clip; }
body { background: var(--bg); color: var(--text); font: 400 1rem/1.6 var(--face); -webkit-text-size-adjust: 100%; }
h1, h2, h3, p, dl, dd, ul { margin: 0; }
ul { padding: 0; list-style: none; }
h1, h2, h3 { font-weight: 600; line-height: 1.3; }
h1 { font-size: 1.875rem; letter-spacing: -.01em; overflow-wrap: anywhere; }
h2 { font-size: 1.125rem; }
h3 { font-size: 1rem; }
img { display: block; max-width: 100%; height: auto; }
a { color: var(--accent); text-underline-offset: .28em; text-decoration-thickness: 1px; }
button, input { font: inherit; color: inherit; }
button { cursor: pointer; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 3px; }
.hidden { display: none !important; }
.muted { color: var(--dim); }
.mono { font-variant-numeric: tabular-nums; }
.wrap { width: min(1240px, 100% - 48px); margin-inline: auto; }
.skip { position: absolute; left: 12px; top: -80px; z-index: 5; padding: 10px 16px; background: var(--accent); color: var(--on-accent); }
.skip:focus { top: 12px; }

/* the bar at the top */
.top { background: var(--well); border-bottom: 1px solid var(--line); }
.top .wrap { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 4px 32px; min-height: 72px; padding-block: 10px; }
.brand { display: inline-flex; align-items: center; gap: 12px; color: var(--text); font-weight: 600; font-size: 1.125rem; text-decoration: none; }
.brand small { color: var(--dim); font-weight: 400; font-size: .8125rem; }
.links { display: flex; flex-wrap: wrap; align-items: center; gap: 0 24px; }
.link { display: inline-flex; align-items: center; min-height: 44px; padding: 0; border: 0; background: none; color: var(--dim); font-size: .9375rem; text-decoration: none; }
.link:hover { color: var(--text); text-decoration: underline; }

/* controls */
.btn { display: inline-flex; align-items: center; justify-content: center; min-height: 44px; padding: 8px 16px; border: 1px solid var(--edge); border-radius: 4px; background: none; font-size: .9375rem; line-height: 1.3; }
.btn:hover { border-color: var(--accent); }
.btn.first { background: var(--accent); border-color: var(--accent); color: var(--on-accent); font-weight: 600; }
.btn:active { transform: translateY(1px); }
.field { display: grid; gap: 6px; font-size: .9375rem; color: var(--dim); }
.field input, .controls input { width: 100%; min-height: 48px; padding: 8px 14px; border: 1px solid var(--edge); border-radius: 4px; background: var(--well); color: var(--text); font-size: 1rem; }
::placeholder { color: var(--dim); opacity: 1; }
.err { min-height: 1.6em; color: var(--critical); }

/* choosing a capture */
.pick { display: grid; grid-template-columns: minmax(0, 7fr) minmax(0, 5fr); gap: 24px 48px; padding-block: 56px 72px; }
.pick > header { grid-column: 1 / -1; }
.pick > header p { margin-top: 8px; max-width: 44em; color: var(--dim); }
.samples { display: grid; border-top: 1px solid var(--line); }
.samp { display: grid; grid-template-columns: minmax(0, 13rem) minmax(0, 1fr); gap: 4px 24px; align-items: baseline; width: 100%; padding: 18px 12px; border: 0; border-bottom: 1px solid var(--line); background: none; text-align: left; }
.samp b { font-weight: 600; font-size: 1.0625rem; }
.samp span { color: var(--dim); font-size: .9375rem; }
.samp:hover { background: var(--raised); }
.samp:hover b { color: var(--accent); }
.drop { display: grid; align-content: center; justify-items: center; gap: 8px; width: 100%; min-height: 260px; padding: 32px 24px; border: 2px dashed var(--edge); border-radius: 6px; background: var(--well); text-align: center; }
.drop b { font-weight: 600; font-size: 1.125rem; }
.drop span { color: var(--dim); text-wrap: balance; }
.drop:hover, .drop.hot { border-color: var(--accent); }
.pick .err { grid-column: 1 / -1; }
.spin { padding-block: 72px; color: var(--dim); }

/* a result */
.tools { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; padding-top: 32px; }
.tools > div { display: flex; flex-wrap: wrap; gap: 12px; }
.cap { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 20px; padding-block: 28px 20px; }
.cap p { color: var(--dim); font-size: .9375rem; }
.demo-note { margin-bottom: 24px; padding: 12px 16px; background: var(--raised); color: var(--dim); font-size: .9375rem; }
.demo-note b { color: var(--text); font-weight: 600; }
.focusbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; margin-bottom: 24px; padding: 8px 16px; background: var(--raised); }
.result { display: grid; grid-template-columns: 264px minmax(0, 1fr); gap: 56px; align-items: start; }
.side { display: grid; gap: 36px; }
.facts { border-top: 1px solid var(--line); }
.facts > div { display: flex; justify-content: space-between; gap: 16px; padding-block: 9px; border-bottom: 1px solid var(--line); font-size: .9375rem; }
.facts dt { color: var(--dim); }
.facts dd { font-weight: 600; text-align: right; font-variant-numeric: tabular-nums; }
.facts dd span { display: block; }
.hosts h2 { margin-bottom: 8px; }
.hosts table { border-top: 1px solid var(--line); }
.hosts td { padding: 11px 0 12px; }
.hosts td:last-child { width: 3.5rem; text-align: right; font-weight: 600; font-variant-numeric: tabular-nums; vertical-align: top; }
.bar { height: 6px; margin-top: 7px; background: var(--line); }
.bar span { display: block; height: 100%; }
.clickrow { cursor: pointer; }
.clickrow:hover td { color: var(--accent); }
tr.on td { color: var(--accent); }

.nav { display: flex; gap: 28px; overflow-x: auto; border-bottom: 1px solid var(--line); }
.nav button { flex: none; min-height: 48px; padding: 0 0 2px; border: 0; border-bottom: 3px solid transparent; background: none; color: var(--dim); font-size: 1rem; }
.nav button:hover { color: var(--text); }
.nav button.active { border-color: var(--accent); color: var(--text); font-weight: 600; }
.nav button:focus-visible { outline-offset: -3px; }
.keyhint { padding-block: 12px 24px; font-size: .875rem; }
.keyhint kbd { display: inline-block; min-width: 1.7em; padding: 1px 6px; border: 1px solid var(--line); border-radius: 3px; background: var(--well); color: var(--text); font: .8125rem/1.5 var(--mono); text-align: center; }
.panel { display: none; overflow-x: auto; }
.panel.active { display: block; }
.panel > h2 { margin: 32px 0 12px; }
.panel > h2:first-child { margin-top: 0; }

table { width: 100%; border-collapse: collapse; font-size: .9375rem; }
th, td { padding: 11px 16px 11px 0; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
th { color: var(--dim); font-weight: 400; font-size: .875rem; white-space: nowrap; }
th.sortable button { padding: 0; border: 0; background: none; color: inherit; font-size: inherit; }
th.sortable { cursor: pointer; }
th.sortable:hover { color: var(--text); }
th.by { color: var(--text); font-weight: 600; }
td .bar { min-width: 140px; margin-top: 9px; }
.sev { font-weight: 600; }
.kind, .num { white-space: nowrap; }
p, li, .samp span { text-wrap: pretty; }

.inc { margin-top: 24px; padding: 24px; background: var(--raised); }
.inc .head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 4px 24px; }
.inc h3 { font-size: 1.125rem; }
.inc .host { color: var(--text); cursor: pointer; }
.inc .host:hover { color: var(--accent); }
.inc .sure { font-weight: 600; white-space: nowrap; }
.inc .about { margin-top: 2px; }
.summary { margin-top: 12px; max-width: 72ch; color: var(--dim); }
.tl { margin-top: 18px; border-top: 1px solid var(--line); }
.tl li { display: grid; grid-template-columns: 5.5rem minmax(0, 1fr); padding-block: 8px; border-bottom: 1px solid var(--line); font-size: .9375rem; }
.tl .t { color: var(--accent); font-variant-numeric: tabular-nums; }
.inc .btn { margin-top: 20px; }
.evidence { margin-top: 20px; overflow-x: auto; }
.evidence h4 { margin: 20px 0 8px; font-weight: 600; font-size: .9375rem; }
.evidence h4:first-child { margin-top: 0; }
.ev-f { padding-block: 6px; font-size: .9375rem; }

.controls { display: flex; flex-wrap: wrap; align-items: center; gap: 12px 24px; margin-bottom: 12px; }
.controls input { flex: 1 1 260px; max-width: 420px; }
.pickers { display: flex; flex-wrap: wrap; gap: 0 20px; }
.pickers button { min-height: 44px; padding: 0; border: 0; border-bottom: 2px solid transparent; background: none; color: var(--dim); font-size: .9375rem; }
.pickers button:hover { color: var(--text); }
.pickers button.on { border-color: var(--accent); color: var(--text); font-weight: 600; }
.matrix { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 24px 32px; margin-bottom: 28px; }
.matrix h3 { padding-bottom: 8px; border-bottom: 1px solid var(--line); }
.matrix p { padding-block: 8px; font-size: .9375rem; color: var(--dim); }
.matrix b { color: var(--text); font-weight: 600; }

.chart { overflow-x: auto; background: var(--well); }
.chart svg { display: block; width: 100%; min-width: 600px; height: auto; font-family: var(--face); }
.chart .bars { height: 140px; }
.axis { display: flex; justify-content: space-between; gap: 16px; padding-top: 8px; color: var(--dim); font-size: .875rem; }
.legend { display: flex; flex-wrap: wrap; gap: 4px 24px; margin-bottom: 12px; color: var(--dim); font-size: .9375rem; }
.legend i { display: inline-block; width: 11px; height: 11px; margin-right: 8px; border-radius: 50%; }
.note { margin-top: 12px; color: var(--dim); font-size: .9375rem; }
.foot { margin-block: 56px 40px; padding-top: 20px; border-top: 1px solid var(--line); color: var(--dim); font-size: .9375rem; }

@media (max-width: 1000px) {
  .pick, .result { grid-template-columns: minmax(0, 1fr); }
  .result { gap: 36px; }
  .side { grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); }
  .drop { min-height: 180px; }
}
@media (max-width: 640px) {
  .wrap { width: calc(100% - 32px); }
  .samp { grid-template-columns: minmax(0, 1fr); }
  .inc { padding: 20px 16px; }
  .nav { flex-wrap: wrap; gap: 0 20px; margin-bottom: 24px; }
  .nav button { min-height: 44px; }
  .keyhint { display: none; }
  .chart svg { min-width: 0; }
  /* a row of these tables becomes a few lines, with the words its columns no longer say */
  .finds, .finds tbody, .talks, .talks tbody { display: block; }
  .finds tr, .talks tr { display: grid; gap: 2px 12px; padding-block: 12px; border-bottom: 1px solid var(--line); }
  .finds td, .talks td { padding: 0; border: 0; }
  .finds tr:first-child, .talks.brief tr:first-child, .talks th:not(.sortable) { display: none; }
  .finds tr { grid-template-columns: auto minmax(0, 1fr) auto; }
  .finds .src { grid-column: 1 / 3; }
  .finds .dst { grid-column: 1 / -1; }
  .finds .dst:not(:empty)::before { content: 'to '; color: var(--dim); }
  .finds .att { grid-area: 1 / 3; }
  .finds .detail, .finds td[colspan], .talks td[colspan] { grid-column: 1 / -1; }
  .talks tr { grid-template-columns: auto auto minmax(0, 1fr); }
  .talks tr:first-child { display: flex; flex-wrap: wrap; gap: 0 20px; padding-top: 0; }
  .talks tr:first-child::before { content: 'Order by'; color: var(--dim); font-size: .875rem; }
  .talks th { padding: 0; border: 0; }
  .talks th button { text-decoration: underline; text-underline-offset: .28em; }
  .talks .dur { grid-area: 1 / 3; text-align: right; }
  .talks .src { grid-column: 1 / 3; overflow-wrap: anywhere; }
  .talks .dst { grid-column: 1; overflow-wrap: anywhere; }
  .talks .dst::before { content: 'to '; color: var(--dim); }
  .talks .out, .talks .in { grid-column: 3; text-align: right; }
  .talks .out { grid-row: 2; }
  .talks .in { grid-row: 3; }
  .talks .out::before { content: 'out '; color: var(--dim); }
  .talks .in::before { content: 'in '; color: var(--dim); }
  .talks .port { grid-column: 2; }
  .talks .port::before { content: 'port '; color: var(--dim); }
  .talks .name { grid-column: 1 / -1; overflow-wrap: anywhere; }
  .talks .name:empty { display: none; }
  .talks.brief .out { grid-row: 1; }
  .talks.brief .dst, .talks.brief .port, .talks.brief .in { grid-row: 2; }
  .tools .btn { flex: 1 1 auto; }
}
@media (prefers-reduced-motion: no-preference) { .btn, .link, .samp, .drop { transition: border-color .15s, background-color .15s, color .15s; } }
@media print {
  :root { color-scheme: light; --bg: #fff; --raised: #fff; --well: #fff; --line: #c9d3cf; --edge: #8fa39b; --text: #12201b; --dim: #41544c; --accent: #7a5600; --critical: #a3271a; --high: #a34416; --medium: #7a5600; --low: #1f6b57; --good: #1f6b2f; --cool: #1d4f7d; }
  .top, .tools, .nav, .keyhint, .controls { display: none; }
}
"""

_JS = r"""
var DATA = null, DATA_NAME = "capture.pcap", currentScenario = null, currentTab = "inc";
var findSev = "all", findQ = "", flowSort = "out", flowDir = "desc", flowQ = "", focusHost = null;

function $(s, r) { return (r || document).querySelector(s); }
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
  });
}
function fmtBytes(n) { n = Number(n) || 0; var u = ["B", "KB", "MB", "GB", "TB"], i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; } return (i === 0 ? n : n.toFixed(1)) + " " + u[i]; }
function fmtDur(s) { s = Math.floor(Number(s) || 0); var h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), x = s % 60; return h ? h + "h " + m + "m" : (m ? m + "m " + x + "s" : x + "s"); }
function clock(ts) { if (!ts) return "--:--:--"; return new Date(ts * 1000).toISOString().substr(11, 8); }
var SEV = { critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "var(--low)", info: "var(--dim)" };
function scoreColor(v) { return v >= 70 ? "var(--critical)" : v >= 40 ? "var(--accent)" : "var(--low)"; }
function confColor(v) { return v >= 70 ? "var(--critical)" : v >= 45 ? "var(--accent)" : "var(--low)"; }
var TACTIC_ORDER = ["Discovery", "Credential Access", "Command and Control", "Exfiltration"];
var TECH_TACTIC = {
  "T1046": "Discovery", "T1040": "Credential Access", "T1552": "Credential Access",
  "T1071": "Command and Control", "T1071.001": "Command and Control",
  "T1071.004": "Command and Control", "T1568.002": "Command and Control",
  "T1572": "Command and Control", "T1048": "Exfiltration"
};

// The hosted demo keeps its view in the address. This page does not.
function updateHash() {}
function switchTab(tab) {
  Array.prototype.forEach.call(document.querySelectorAll(".nav button"), function (x) { if (x.getAttribute("data-tab") === tab) x.classList.add("active"); else x.classList.remove("active"); });
  Array.prototype.forEach.call(document.querySelectorAll(".panel"), function (x) { if (x.id === "p-" + tab) x.classList.add("active"); else x.classList.remove("active"); });
  currentTab = tab; updateHash();
}

// ---------- analysis ----------
function busy(on) { $("#spin").classList.toggle("hidden", !on); $("#intro").classList.toggle("hidden", on); if (on) $("#err").textContent = ""; }
function show(reply) {
  busy(true);
  reply.then(function (r) {
    if (!r.ok) return r.text().then(function (t) { throw new Error(t || ("error " + r.status)); });
    return r.json();
  }).then(function (d) { busy(true); $("#spin").classList.add("hidden"); DATA_NAME = d.path || "capture.pcap"; render(d); })
    .catch(function (e) { busy(false); $("#err").textContent = String(e.message || e); });
}
function analyzeBytes(buf) { show(fetch("/api/analyze", { method: "POST", body: buf })); }
function loadSample() { show(fetch("/api/sample")); }

// ---------- render ----------
// This part is the same in docs/app/ui.js and in nethawk/serve.py: change both.
var KIND = {
  port_scan: "Port scan", external_fanout: "Fan out", dns_tunnel: "DNS tunnel", dga: "Failed lookups", beacon: "Beacon",
  exfil: "Large upload", cleartext_creds: "Clear text credentials", cleartext_protocol: "Clear text service",
  long_connection: "Long connection", rare_user_agent: "Automation agent", ioc: "Known indicator"
};
function kind(c) { return KIND[c] || cap(String(c).replace(/_/g, " ")); }
function cap(s) { s = String(s); return s.charAt(0).toUpperCase() + s.slice(1); }
function sev(s) { return '<span class="sev" style="color:' + (SEV[s] || "var(--dim)") + '">' + esc(cap(s)) + "</span>"; }
function fact(name, value) { return "<div><dt>" + esc(name) + "</dt><dd>" + value + "</dd></div>"; }
// the drawings are laid out narrower on a phone
function small() { return window.innerWidth <= 640; }
function each(sel, fn, root) { Array.prototype.forEach.call((root || document).querySelectorAll(sel), fn); }

function setFocus(h) {
  focusHost = (focusHost === h) ? null : h;
  var bar = $("#focusbar");
  if (bar) {
    if (focusHost) {
      bar.innerHTML = '<span>Showing only <b class="mono">' + esc(focusHost) + '</b></span> <button type="button" class="link" id="clearfocus">Show all hosts</button>';
      bar.classList.remove("hidden");
      $("#clearfocus").onclick = function () { setFocus(focusHost); };
    } else { bar.classList.add("hidden"); bar.innerHTML = ""; }
  }
  each("#dash tr[data-host]", function (tr) {
    if (tr.getAttribute("data-host") === focusHost) tr.classList.add("on"); else tr.classList.remove("on");
  });
  renderFindings(); renderFlows(); renderNetwork(); updateHash();
}

function navHosts() {
  var hs = DATA.host_scores || {};
  var list = Object.keys(hs).sort(function (a, b) { return hs[b] - hs[a]; });
  return list.length ? list : (DATA.hosts_internal || []).slice();
}
function moveFocus(delta) {
  var list = navHosts(); if (!list.length) return;
  var idx = list.indexOf(focusHost);
  var next = idx < 0 ? (delta > 0 ? 0 : list.length - 1) : (idx + delta + list.length) % list.length;
  var host = list[next];
  if (host !== focusHost) { focusHost = null; setFocus(host); }
}

function render(data) {
  DATA = data; focusHost = null;
  var count = {}; (data.findings || []).forEach(function (f) { count[f.severity] = (count[f.severity] || 0) + 1; });
  var started = data.first_ts ? new Date(data.first_ts * 1000).toISOString().replace("T", " ").substr(0, 19) + " UTC" : "at an unknown time";

  var html = '<div class="cap"><h1>' + esc(DATA_NAME) + "</h1><p>Capture started " + esc(started) + "</p></div>";
  if (currentScenario) html += '<p class="demo-note"><b>Demo data:</b> these results come from a sample capture and only show how the tool works. Every host, domain and organization in it is fictional.</p>';
  html += '<div id="focusbar" class="focusbar hidden"></div>';

  html += '<div class="result"><div class="side"><dl class="facts">';
  html += fact("Packets", Number(data.packet_count || 0).toLocaleString("en"));
  html += fact("Conversations", (data.flows || []).length);
  html += fact("Duration", esc(fmtDur(data.duration)));
  html += fact("Hosts inside", (data.hosts_internal || []).length);
  html += fact("Hosts outside", (data.hosts_external || []).length);
  html += fact("Incidents", (data.incidents || []).length);
  var levels = ["critical", "high", "medium", "low", "info"].filter(function (s) { return count[s]; });
  html += fact("Findings", levels.length ? levels.map(function (s) { return '<span style="color:' + SEV[s] + '">' + count[s] + " " + s + "</span>"; }).join("") : '<span style="color:var(--good)">None</span>');
  html += "</dl>";

  var hs = data.host_scores || {}; var keys = Object.keys(hs).sort(function (a, b) { return hs[b] - hs[a]; });
  if (keys.length) {
    html += '<section class="hosts"><h2>Hosts by risk</h2><table>';
    keys.forEach(function (k) {
      var v = hs[k];
      html += '<tr data-host="' + esc(k) + '" class="clickrow"><td class="mono">' + esc(k) + '<div class="bar"><span style="width:' + Math.min(100, v) + "%;background:" + scoreColor(v) + '"></span></div></td><td>' + v + "</td></tr>";
    });
    html += "</table></section>";
  }
  html += "</div><div>";

  html += '<div class="nav">'
    + '<button type="button" data-tab="inc" class="active">Incidents</button>'
    + '<button type="button" data-tab="find">Findings</button>'
    + '<button type="button" data-tab="flow">Conversations</button>'
    + '<button type="button" data-tab="net">Network</button>'
    + '<button type="button" data-tab="traf">Traffic</button></div>';
  html += '<p class="keyhint muted"><kbd>1</kbd> to <kbd>5</kbd> change the view, <kbd>&uarr;</kbd> <kbd>&darr;</kbd> step through the hosts, <kbd>Esc</kbd> shows them all again</p>';
  html += '<div id="p-inc" class="panel active"></div>';
  html += '<div id="p-find" class="panel"></div>';
  html += '<div id="p-flow" class="panel"></div>';
  html += '<div id="p-net" class="panel"></div>';
  html += '<div id="p-traf" class="panel"></div>';
  html += "</div></div>";
  html += '<p class="foot">Read by NetHawk ' + esc(data.version || "") + " on this machine. Nothing was uploaded. Use it only on captures from systems you own or have written permission to test.</p>";

  $("#dash").innerHTML = html;
  currentTab = "inc";
  each(".nav button", function (b) { b.onclick = function () { switchTab(b.getAttribute("data-tab")); }; });
  each("#dash tr[data-host]", function (tr) { tr.onclick = function () { setFocus(tr.getAttribute("data-host")); }; });
  renderIncidents(); renderFindings(); renderFlows(); renderNetwork(); renderTraffic();
}

function attackTimeline(incidents) {
  var events = [];
  incidents.forEach(function (i) { (i.timeline || []).forEach(function (e) { if (e.ts) events.push(e); }); });
  if (events.length < 2) return "";
  var first = Math.min.apply(null, events.map(function (e) { return e.ts; }));
  var last = Math.max.apply(null, events.map(function (e) { return e.ts; }));
  if (clock(first) === clock(last)) return "";
  var firstByHost = {};
  events.forEach(function (e) { if (firstByHost[e.host] == null || e.ts < firstByHost[e.host]) firstByHost[e.host] = e.ts; });
  var hosts = Object.keys(firstByHost).sort(function (a, b) { return firstByHost[a] - firstByHost[b]; });
  var W = small() ? 420 : 840, padL = small() ? 116 : 150, padR = small() ? 20 : 36, top = 20, laneH = 46, H = top + hosts.length * laneH + 38, span = last - first;
  function x(ts) { return padL + (ts - first) / span * (W - padL - padR); }
  var svg = "";
  hosts.forEach(function (h, i) {
    var y = top + i * laneH + laneH / 2;
    svg += '<line x1="' + padL + '" y1="' + y + '" x2="' + (W - padR) + '" y2="' + y + '" stroke="var(--line)" stroke-width="1"/>';
    svg += '<text x="' + (small() ? 12 : 20) + '" y="' + (y + 5) + '" font-size="14" fill="var(--text)">' + esc(h.length > 15 ? shortHost(h) : h) + "</text>";
    var evs = events.filter(function (e) { return e.host === h; }).sort(function (a, b) { return a.ts - b.ts; });
    for (var j = 1; j < evs.length; j++) svg += '<line x1="' + x(evs[j - 1].ts).toFixed(1) + '" y1="' + y + '" x2="' + x(evs[j].ts).toFixed(1) + '" y2="' + y + '" stroke="var(--accent)" stroke-width="2"/>';
    evs.forEach(function (e) { svg += '<circle cx="' + x(e.ts).toFixed(1) + '" cy="' + y + '" r="6" fill="var(--accent)"><title>' + clock(e.ts) + "  " + esc(e.text) + "</title></circle>"; });
  });
  [0, 0.5, 1].forEach(function (f) {
    var ts = first + span * f, anchor = f === 0 ? "start" : f === 1 ? "end" : "middle";
    if (f === 0.5 && (clock(ts) === clock(first) || clock(ts) === clock(last))) return;
    svg += '<text x="' + (x(ts) + (f === 0 ? -6 : f === 1 ? 6 : 0)).toFixed(1) + '" y="' + (H - 16) + '" font-size="13" fill="var(--dim)" text-anchor="' + anchor + '">' + clock(ts) + "</text>";
  });
  return '<h2>The attack in time</h2><div class="chart"><svg viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Events of each host in time">' + svg + "</svg></div>";
}

function incidentEvidence(inc) {
  var h = '<div class="evidence hidden">';
  if (inc.findings && inc.findings.length) {
    h += "<h4>Findings behind this incident</h4>";
    inc.findings.forEach(function (f) {
      var att = (f.mitre || []).map(function (m) { return m.id; }).join(" ");
      h += '<p class="ev-f">' + sev(f.severity) + ", " + esc(kind(f.category).toLowerCase().replace("dns", "DNS")) + (att ? ' <span class="muted">(' + esc(att) + ")</span>" : "")
        + '. <span class="muted">' + esc(f.detail) + "</span></p>";
    });
  }
  var indSet = {}; (inc.indicators || []).forEach(function (x) { indSet[x] = 1; });
  var flows = (DATA.flows || []).filter(function (fl) { return fl.src === inc.host && (indSet[fl.dst] || indSet[fl.sni] || indSet[fl.http_host]); });
  if (!flows.length) flows = (DATA.flows || []).filter(function (fl) { return fl.src === inc.host; });
  flows = flows.slice(0, 12);
  if (flows.length) {
    h += "<h4>The conversations it rests on</h4><table class='talks brief'><tr><th>Start</th><th>Destination</th><th>Port</th><th>Out</th><th>In</th><th>Name</th></tr>";
    flows.forEach(function (fl) {
      var name = fl.sni || fl.http_host || "";
      h += '<tr><td class="mono start">' + clock(fl.first_ts) + '</td><td class="mono dst">' + esc(fl.dst) + '</td><td class="mono num port">' + fl.dst_port + '</td><td class="mono num out">' + fmtBytes(fl.bytes_out) + '</td><td class="mono num in">' + fmtBytes(fl.bytes_in) + '</td><td class="muted name">' + esc(name) + "</td></tr>";
    });
    h += "</table>";
  }
  return h + "</div>";
}

function renderIncidents() {
  var el = $("#p-inc"); var inc = DATA.incidents || [];
  if (!inc.length) { el.innerHTML = '<p class="muted">No incident in this capture. The other views still show what it holds.</p>'; return; }
  var h = attackTimeline(inc);
  inc.forEach(function (i) {
    h += '<article class="inc"><div class="head"><h3><span class="host mono" data-host="' + esc(i.host) + '">' + esc(i.host) + "</span></h3>"
      + '<span class="sure" style="color:' + confColor(i.confidence) + '">Confidence ' + i.confidence + '%</span></div><p class="about">' + esc(i.hypothesis) + "</p>";
    // the summary opens with the host, the hypothesis and the confidence, which stand right above it
    var words = String(i.summary || "").replace(/^.*?\(confidence \d+%\)\.\s*/, "");
    if (words) h += '<p class="summary">' + esc(words) + "</p>";
    if (i.timeline && i.timeline.length) { h += '<ul class="tl">'; i.timeline.forEach(function (e) { h += '<li><span class="t">' + clock(e.ts) + "</span><span>" + esc(e.text) + "</span></li>"; }); h += "</ul>"; }
    h += '<button type="button" class="btn ev-toggle" aria-expanded="false">Show evidence</button>';
    h += incidentEvidence(i);
    h += "</article>";
  });
  el.innerHTML = h;
  each(".host[data-host]", function (s) { s.onclick = function () { setFocus(s.getAttribute("data-host")); }; }, el);
  each(".ev-toggle", function (btn) {
    btn.onclick = function () { var hidden = btn.nextElementSibling.classList.toggle("hidden"); btn.textContent = hidden ? "Show evidence" : "Hide evidence"; btn.setAttribute("aria-expanded", String(!hidden)); };
  }, el);
}

function techniquesObserved() {
  var seen = {}, list = [];
  (DATA.findings || []).forEach(function (f) { (f.mitre || []).forEach(function (m) { if (!seen[m.id]) { seen[m.id] = 1; list.push(m); } }); });
  return list;
}

function attckMatrix() {
  var techs = techniquesObserved(); if (!techs.length) return "";
  var byTactic = {};
  techs.forEach(function (m) { var t = TECH_TACTIC[m.id] || "Other"; (byTactic[t] = byTactic[t] || []).push(m); });
  var order = TACTIC_ORDER.filter(function (t) { return byTactic[t]; });
  Object.keys(byTactic).forEach(function (t) { if (order.indexOf(t) < 0) order.push(t); });
  var h = '<h2>Techniques seen, by ATT&amp;CK tactic</h2><div class="matrix">';
  order.forEach(function (t) {
    h += "<section><h3>" + esc(t) + "</h3>";
    byTactic[t].forEach(function (m) { h += "<p><b>" + esc(m.id) + "</b> " + esc(m.name) + "</p>"; });
    h += "</section>";
  });
  return h + "</div>";
}

function renderFindings() {
  var el = $("#p-find");
  var c = '<h2>Findings</h2><div class="controls"><div class="pickers">';
  ["all", "critical", "high", "medium", "low"].forEach(function (s) { c += '<button type="button" class="' + (findSev === s ? "on" : "") + '" data-sev="' + s + '">' + cap(s) + "</button>"; });
  c += '</div><input type="text" id="fq" placeholder="Search the findings" aria-label="Search the findings" value="' + esc(findQ) + '"></div>';
  var rows = (DATA.findings || []).filter(function (f) {
    if (focusHost && f.src !== focusHost && f.dst !== focusHost) return false;
    if (findSev !== "all" && f.severity !== findSev) return false;
    if (findQ) { var s = (f.category + " " + f.src + " " + f.dst + " " + f.title + " " + f.detail).toLowerCase(); if (s.indexOf(findQ.toLowerCase()) < 0) return false; }
    return true;
  });
  var t = "<table class='finds'><tr><th>Severity</th><th>Kind</th><th>Source</th><th>Target</th><th>ATT&amp;CK</th><th>Detail</th></tr>";
  if (!rows.length) t += '<tr><td colspan="6" class="muted">No finding matches.</td></tr>';
  rows.forEach(function (f) {
    var att = (f.mitre || []).map(function (m) { return m.id; }).join(" ");
    t += "<tr><td>" + sev(f.severity) + '</td><td class="kind">' + esc(kind(f.category)) + '</td><td class="mono src">' + esc(f.src) + '</td><td class="mono dst">' + esc(f.dst || "") + "</td>"
      + '<td class="muted mono att">' + esc(att) + '</td><td class="muted detail">' + esc(f.detail) + "</td></tr>";
  });
  el.innerHTML = attckMatrix() + c + t + "</table>";
  each("[data-sev]", function (b) { b.onclick = function () { findSev = b.getAttribute("data-sev"); renderFindings(); }; }, el);
  var q = $("#fq", el); q.oninput = function () { findQ = q.value; var pos = q.selectionStart; renderFindings(); var nq = $("#fq"); if (nq) { nq.focus(); try { nq.selectionStart = nq.selectionEnd = pos; } catch (e) {} } };
}

function renderFlows() {
  var el = $("#p-flow");
  var c = '<h2>Conversations</h2><div class="controls"><input type="text" id="flq" placeholder="Filter by host, port or name" aria-label="Filter by host, port or name" value="' + esc(flowQ) + '"></div>';
  var flows = (DATA.flows || []).slice();
  if (focusHost) flows = flows.filter(function (f) { return f.src === focusHost || f.dst === focusHost; });
  if (flowQ) { var q = flowQ.toLowerCase(); flows = flows.filter(function (f) { var s = (f.src + " " + f.dst + " " + f.dst_port + " " + (f.sni || "") + " " + (f.http_host || "") + " " + f.proto).toLowerCase(); return s.indexOf(q) >= 0; }); }
  flows.sort(function (a, b) {
    var x, y;
    if (flowSort === "out") { x = a.bytes_out; y = b.bytes_out; }
    else if (flowSort === "duration") { x = a.duration; y = b.duration; }
    else if (flowSort === "port") { x = a.dst_port; y = b.dst_port; }
    else { x = a.first_ts; y = b.first_ts; }
    return flowDir === "desc" ? y - x : x - y;
  });
  var total = flows.length, most = 500, shown = flows.slice(0, most);
  function th(k, label) { var by = flowSort === k; return '<th class="sortable' + (by ? " by" : "") + '" data-k="' + k + '"' + (by ? ' aria-sort="' + (flowDir === "desc" ? "descending" : "ascending") + '"' : "") + '><button type="button">' + label + (by ? (flowDir === "desc" ? " \u2193" : " \u2191") : "") + "</button></th>"; }
  var t = "<table class='talks'><tr>" + th("start", "Start") + "<th>Protocol</th><th>Source</th><th>Destination</th>" + th("port", "Port") + th("out", "Out") + "<th>In</th>" + th("duration", "Duration") + "<th>Name</th></tr>";
  if (!shown.length) t += '<tr><td colspan="9" class="muted">No conversation matches.</td></tr>';
  shown.forEach(function (f) {
    var name = f.sni || f.http_host || "";
    t += '<tr><td class="mono start">' + clock(f.first_ts) + '</td><td class="proto">' + esc(f.proto) + "</td>"
      + '<td class="mono src">' + esc(f.src) + ":" + f.src_port + '</td><td class="mono dst">' + esc(f.dst) + "</td>"
      + '<td class="mono num port">' + f.dst_port + '</td><td class="mono num out">' + fmtBytes(f.bytes_out) + "</td>"
      + '<td class="mono num in">' + fmtBytes(f.bytes_in) + '</td><td class="mono num dur">' + fmtDur(f.duration) + "</td>"
      + '<td class="muted name">' + esc(name) + "</td></tr>";
  });
  t += "</table>";
  if (total > most) t += '<p class="note">The first ' + most + " of " + total + " conversations. Use the filter to narrow them down.</p>";
  el.innerHTML = c + t;
  each("th.sortable", function (h) {
    h.onclick = function () { var k = h.getAttribute("data-k"); if (flowSort === k) { flowDir = flowDir === "desc" ? "asc" : "desc"; } else { flowSort = k; flowDir = "desc"; } renderFlows(); };
  }, el);
  var q2 = $("#flq", el); q2.oninput = function () { flowQ = q2.value; var pos = q2.selectionStart; renderFlows(); var nq = $("#flq"); if (nq) { nq.focus(); try { nq.selectionStart = nq.selectionEnd = pos; } catch (e) {} } };
}

function shortHost(h) {
  if (h.indexOf(":") >= 0) return h.split(":").slice(-2).join(":");
  var p = h.split("."); return p.length === 4 ? p.slice(-2).join(".") : h;
}

function renderNetwork() {
  var el = $("#p-net");
  var flows = DATA.flows || [];
  if (!flows.length) { el.innerHTML = '<p class="muted">No conversations to draw.</p>'; return; }
  var bytesBy = {}, edges = {};
  flows.forEach(function (f) {
    var w = f.bytes_out + f.bytes_in;
    bytesBy[f.src] = (bytesBy[f.src] || 0) + w; bytesBy[f.dst] = (bytesBy[f.dst] || 0) + w;
    var k = f.src < f.dst ? f.src + "|" + f.dst : f.dst + "|" + f.src;
    edges[k] = (edges[k] || 0) + w;
  });
  var hosts = Object.keys(bytesBy).sort(function (a, b) { return bytesBy[b] - bytesBy[a]; });
  var most = 40, shown = hosts.slice(0, most), W = small() ? 430 : 840, H = small() ? 330 : 520, cx = W / 2, cy = H / 2, R = small() ? 105 : 200, off = small() ? 16 : 24, N = shown.length, posByHost = {};
  shown.forEach(function (h, i) { var a = -Math.PI / 2 + 2 * Math.PI * i / Math.max(1, N); posByHost[h] = { h: h, a: a, x: cx + R * Math.cos(a), y: cy + R * Math.sin(a) }; });
  var internalSet = {}; (DATA.hosts_internal || []).forEach(function (h) { internalSet[h] = 1; });
  var scores = DATA.host_scores || {};
  var neighbors = {};
  if (focusHost) Object.keys(edges).forEach(function (k) { var pr = k.split("|"); if (pr[0] === focusHost) neighbors[pr[1]] = 1; else if (pr[1] === focusHost) neighbors[pr[0]] = 1; });
  var emax = Math.max.apply(null, Object.keys(edges).map(function (k) { return edges[k]; }).concat([1]));
  var lines = "";
  Object.keys(edges).forEach(function (k) {
    var pr = k.split("|"); if (!posByHost[pr[0]] || !posByHost[pr[1]]) return;
    var p1 = posByHost[pr[0]], p2 = posByHost[pr[1]], op;
    if (focusHost) op = (pr[0] === focusHost || pr[1] === focusHost) ? 0.9 : 0.08;
    else op = 0.28 + 0.6 * edges[k] / emax;
    lines += '<line x1="' + p1.x.toFixed(1) + '" y1="' + p1.y.toFixed(1) + '" x2="' + p2.x.toFixed(1) + '" y2="' + p2.y.toFixed(1) + '" stroke="var(--low)" stroke-opacity="' + op.toFixed(2) + '" stroke-width="' + (1 + 2 * edges[k] / emax).toFixed(1) + '"/>';
  });
  var bmax = Math.max.apply(null, shown.map(function (h) { return bytesBy[h]; }).concat([1])), nodes = "", labels = "";
  shown.forEach(function (h) {
    var p = posByHost[h], sc = scores[h] || 0;
    var color = sc >= 70 ? "var(--critical)" : sc >= 40 ? "var(--accent)" : internalSet[h] ? "var(--low)" : "var(--dim)";
    var r = (6 + 10 * Math.sqrt(bytesBy[h] / bmax)).toFixed(1);
    var op = !focusHost ? 1 : (h === focusHost || neighbors[h] ? 1 : 0.2);
    nodes += '<circle data-host="' + esc(h) + '" cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="' + r + '" fill="' + color + '" fill-opacity="' + op + '" stroke="' + (h === focusHost ? "var(--text)" : "var(--well)") + '" stroke-width="2" style="cursor:pointer"><title>' + esc(h) + (sc ? ", risk " + sc : "") + ", " + fmtBytes(bytesBy[h]) + "</title></circle>";
    var showLabel = N <= 14 || (!focusHost && (sc >= 40 || bytesBy[h] >= 0.14 * bmax)) || (focusHost && (h === focusHost || neighbors[h]));
    if (showLabel) {
      var lx = cx + (R + off) * Math.cos(p.a), ly = cy + (R + 24) * Math.sin(p.a);
      var anchor = Math.cos(p.a) < -0.3 ? "end" : (Math.cos(p.a) > 0.3 ? "start" : "middle");
      labels += '<text x="' + lx.toFixed(1) + '" y="' + (ly + 5).toFixed(1) + '" text-anchor="' + anchor + '" font-size="14" fill="var(--text)" fill-opacity="' + op + '">' + esc(h.length > 15 ? shortHost(h) : h) + "</text>";
    }
  });
  var legend = '<div class="legend">'
    + '<span><i style="background:var(--critical)"></i>Risk of 70 or more</span>'
    + '<span><i style="background:var(--accent)"></i>Risk of 40 to 69</span>'
    + '<span><i style="background:var(--low)"></i>Inside the network</span>'
    + '<span><i style="background:var(--dim)"></i>Outside</span></div>';
  var note = '<p class="note">' + (hosts.length > most ? "The " + most + " busiest of " + hosts.length + " hosts. " : "") + "The larger the circle, the more it sent and received. Press a host to see only its conversations.</p>";
  el.innerHTML = "<h2>Who talked to whom</h2>" + legend
    + '<div class="chart"><svg viewBox="0 0 ' + W + " " + H + '" role="img" aria-label="Hosts and the conversations between them">' + lines + nodes + labels + "</svg></div>" + note;
  each("circle[data-host]", function (c) { c.onclick = function () { setFocus(c.getAttribute("data-host")); }; }, el);
}

function activityChart(act) {
  if (!act || !act.buckets || act.buckets.length < 2) return "";
  var b = act.buckets, n = b.length;
  var max = Math.max.apply(null, b.map(function (x) { return x.bytes; }).concat([1]));
  var W = n * 10, H = 120, bars = "";
  b.forEach(function (x, i) {
    var bh = x.bytes ? Math.max(1, Math.round((H - 12) * x.bytes / max)) : 0;
    bars += '<rect x="' + (i * 10 + 1) + '" y="' + (H - bh) + '" width="8" height="' + bh + '" fill="var(--accent)"><title>' + clock(x.t) + "  " + fmtBytes(x.bytes) + "  " + x.packets + " packets</title></rect>";
  });
  var endT = b[n - 1].t + (act.bucket_seconds || 0);
  return '<h2>Bytes over time</h2><div class="chart"><svg class="bars" viewBox="0 0 ' + W + " " + H + '" preserveAspectRatio="none" role="img" aria-label="Bytes over time">' + bars + "</svg></div>"
    + '<div class="axis"><span>' + clock(b[0].t) + "</span><span>Highest bar " + fmtBytes(max) + "</span><span>" + clock(endT) + "</span></div>";
}

function barRow(name, value, share, color) {
  return '<tr><td class="mono">' + esc(name) + '</td><td class="mono">' + esc(value) + '</td><td><div class="bar"><span style="width:' + share.toFixed(1) + "%;background:" + color + '"></span></div></td></tr>';
}
function renderTraffic() {
  var el = $("#p-traf"); var st = DATA.stats || {};
  var h = activityChart(st.activity);
  var protos = st.protocols || {}; var pk = Object.keys(protos); var pmax = Math.max.apply(null, pk.map(function (k) { return protos[k]; }).concat([1]));
  h += "<h2>Protocols</h2><table><tr><th>Protocol</th><th>Conversations</th><th></th></tr>";
  pk.forEach(function (k) { h += barRow(k, protos[k], 100 * protos[k] / pmax, "var(--low)"); });
  h += "</table>";
  var tt = st.top_talkers || []; var tmax = Math.max.apply(null, tt.map(function (x) { return x.bytes; }).concat([1]));
  h += "<h2>Busiest hosts</h2><table><tr><th>Host</th><th>Sent and received</th><th></th></tr>";
  tt.forEach(function (x) { h += barRow(x.host, fmtBytes(x.bytes), 100 * x.bytes / tmax, "var(--low)"); });
  h += "</table>";
  var tp = st.top_ports || []; var portMax = Math.max.apply(null, tp.map(function (x) { return x.flows; }).concat([1]));
  h += "<h2>Busiest destination ports</h2><table><tr><th>Port</th><th>Conversations</th><th></th></tr>";
  tp.forEach(function (x) { h += barRow(x.port, x.flows, 100 * x.flows / portMax, "var(--low)"); });
  h += "</table>";
  el.innerHTML = h;
}

// WIRE
window.addEventListener("load", function () {
  var dz = $("#drop"), fi = $("#file"), sb = $("#sample");
  if (dz) {
    dz.addEventListener("click", function () { fi.click(); });
    dz.addEventListener("dragover", function (e) { e.preventDefault(); dz.classList.add("hot"); });
    dz.addEventListener("dragleave", function () { dz.classList.remove("hot"); });
    dz.addEventListener("drop", function (e) {
      e.preventDefault(); dz.classList.remove("hot");
      if (e.dataTransfer.files.length) e.dataTransfer.files[0].arrayBuffer().then(analyzeBytes);
    });
    fi.addEventListener("change", function () { if (fi.files.length) fi.files[0].arrayBuffer().then(analyzeBytes); });
  }
  if (sb) sb.addEventListener("click", loadSample);
  // the sample goes when the server has none to offer
  fetch("/api/health").then(function (r) { return r.json(); }).then(function (d) {
    if (sb && !d.sample) $("#samples").classList.add("hidden");
  }).catch(function () {});
  if (window.__EMBEDDED__) { $("#intro").classList.add("hidden"); DATA_NAME = window.__EMBEDDED__.path || DATA_NAME; render(window.__EMBEDDED__); }
  document.addEventListener("keydown", function (e) {
    var tag = e.target && e.target.tagName ? e.target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || !DATA) return;
    if (e.key === "Escape") { if (focusHost) { setFocus(focusHost); e.preventDefault(); } return; }
    if (e.key === "ArrowDown") { moveFocus(1); e.preventDefault(); return; }
    if (e.key === "ArrowUp") { moveFocus(-1); e.preventDefault(); return; }
    if (e.key >= "1" && e.key <= "5") { switchTab(["inc", "find", "flow", "net", "traf"][+e.key - 1]); e.preventDefault(); }
  });
});
"""

_MARK = (
    '<svg width="40" height="40" aria-hidden="true" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 '
    '64">'
    '<rect width="64" height="64" rx="14" fill="#14342b"/>'
    '<g stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 19L32 43L52 19M22 24L32 27L42 24" fill="none" stroke="#ffffff" stroke-width="4.2"/>'
    '<circle cx="12" cy="19" r="6" fill="#14342b"/><circle cx="52" cy="19" r="6" fill="#14342b"/>'
    '<circle cx="32" cy="45" r="6.4" fill="#14342b"/><circle cx="12" cy="19" r="4.6" fill="#ffffff"/>'
    '<circle cx="52" cy="19" r="4.6" fill="#ffffff"/><circle cx="32" cy="45" r="5.4" fill="#ffd166"/>'
    '</g></svg>'
)

_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetHawk</title>
<style>/*CSS*/</style>
</head>
<body>
<header class="top"><div class="wrap"><a class="brand" href="./">/*MARK*/NetHawk <small>/*VER*/</small></a></div></header>
<main class="wrap">
<section id="intro" class="pick">
  <header>
    <h1>Rebuild an attack from a packet capture</h1>
    <p>Open a capture and NetHawk writes out what each suspicious host did and when. The file is read on this machine.</p>
  </header>
  <button type="button" class="drop" id="drop"><b>Open a capture</b><span>Drop a .pcap or .pcapng file here, or press to choose one</span></button>
  <div class="samples" id="samples">
    <button type="button" class="samp" id="sample"><b>The sample capture</b><span>One host calls home every minute and then sends 12 MB out, while another tries the ports of a server.</span></button>
  </div>
  <p id="err" class="err" role="alert"></p>
  <input type="file" id="file" accept=".pcap,.pcapng,.cap" hidden>
</section>
<p id="spin" class="spin hidden" role="status">Reading the capture...</p>
<div id="dash"></div>
</main>
<script>window.__EMBEDDED__=/*EMBEDDED*/;</script>
<script>/*JS*/</script>
</body>
</html>"""


def render_page(embedded_json: str = "null") -> str:
    return (_PAGE
            .replace("/*CSS*/", _CSS)
            .replace("/*MARK*/", _MARK)
            .replace("/*VER*/", __version__)
            .replace("/*EMBEDDED*/", embedded_json)
            .replace("/*JS*/", _JS))


# Core render logic without the browser wiring, for producing static previews.
_JS_CORE = _JS.split("// WIRE", 1)[0]


def render_preview(embedded_json: str) -> str:
    """A self contained, populated page with no network calls, for screenshots."""
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>NetHawk</title><style>{_CSS}</style></head><body>"
            f"<header class='top'><div class='wrap'><span class='brand'>{_MARK}NetHawk "
            f"<small>{__version__}</small></span></div></header>"
            "<main class='wrap'><div id='dash'></div></main>"
            f"<script>{_JS_CORE}\nwindow.__EMBEDDED__={embedded_json};"
            "DATA_NAME=window.__EMBEDDED__.path||DATA_NAME;render(window.__EMBEDDED__);</script>"
            "</body></html>")


def _make_handler(cfg: Config, sample_bytes: Optional[bytes]):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"NetHawk/{__version__}"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            try:
                self.wfile.write(data)
            except BrokenPipeError:
                pass

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(200, render_page(), "text/html; charset=utf-8")
            elif path == "/api/health":
                self._send(200, json.dumps({"status": "ok", "version": __version__,
                                            "sample": sample_bytes is not None}))
            elif path == "/api/sample":
                if sample_bytes is None:
                    self._send(404, json.dumps({"error": "no sample bundled"}))
                    return
                a = analyze_bytes(sample_bytes, cfg, name="sample.pcap")
                payload = {"tool": "nethawk", "version": __version__}
                payload.update(a.to_dict())
                self._send(200, json.dumps(payload))
            elif path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
            else:
                self._send(404, json.dumps({"error": "not found"}))

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if path != "/api/analyze":
                self._send(404, json.dumps({"error": "not found"}))
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length <= 0:
                self._send(400, json.dumps({"error": "empty upload"}))
                return
            if length > MAX_UPLOAD:
                self._send(413, json.dumps({"error": "capture is too large"}))
                return
            data = self.rfile.read(length)
            try:
                a = analyze_bytes(data, cfg, name="upload.pcap")
            except Exception as exc:  # keep the server alive on a bad file
                self._send(400, json.dumps({"error": f"could not analyze capture: {exc}"}))
                return
            payload = {"tool": "nethawk", "version": __version__}
            payload.update(a.to_dict())
            self._send(200, json.dumps(payload))

    return Handler


def run_server(host: str, port: int, cfg: Config, sample_bytes: Optional[bytes] = None,
               open_browser: bool = False) -> int:
    handler = _make_handler(cfg, sample_bytes)
    httpd = ThreadingHTTPServer((host, port), handler)
    shown = host if host not in ("0.0.0.0", "::") else "127.0.0.1"
    url = f"http://{shown}:{port}/"
    print(f"NetHawk GUI is running at {url}")
    print("Open it in your browser and drop a capture in. Press Ctrl C to stop.")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping.")
    finally:
        httpd.server_close()
    return 0
