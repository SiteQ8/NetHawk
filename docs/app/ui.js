/* NetHawk demo front end.
 *
 * Runs entirely in the browser. Analysis happens client side through
 * NetHawkEngine (app/engine.js); nothing is uploaded anywhere.
 *
 * The sign in is a front door for this public demo, not a security control:
 * the check runs in the browser and the credentials are shown on the page.
 */
(function () {
  "use strict";

  // Demo credentials. Shown on the login card on purpose.
  var DEMO_USER = "demo";
  var DEMO_PASS = "nethawk";
  var SESSION_KEY = "nethawk_demo_signed_in";

  var DATA = null;
  var findSev = "all", findQ = "", flowSort = "out", flowDir = "desc", flowQ = "", focusHost = null;
  var currentScenario = null, currentTab = "inc";
  var SCENARIOS = {
    incident: { file: "samples/incident.pcap", name: "incident.pcap" },
    dns_tunnel: { file: "samples/dns_tunnel.pcap", name: "dns_tunnel.pcap" },
    cleartext: { file: "samples/cleartext.pcap", name: "cleartext.pcap" },
    scan: { file: "samples/scan.pcap", name: "scan.pcap" },
    clean: { file: "samples/clean.pcap", name: "clean.pcap" }
  };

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

  // ---------- login ----------
  function showApp() { $("#login").classList.add("hidden"); $("#app").classList.remove("hidden"); $("#signout").classList.remove("hidden"); }
  function signIn(u, p) {
    if (u === DEMO_USER && p === DEMO_PASS) {
      try { sessionStorage.setItem(SESSION_KEY, "1"); } catch (e) {}
      $("#login-err").textContent = "";
      showApp(); applyHash();
      return true;
    }
    $("#login-err").textContent = "That is not the demo account: the name is demo and the password is nethawk.";
    return false;
  }
  function signOut() {
    try { sessionStorage.removeItem(SESSION_KEY); } catch (e) {}
    DATA = null; currentScenario = null;
    try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}
    $("#dash").innerHTML = "";
    $("#intro").classList.remove("hidden");
    $("#exports").classList.add("hidden");
    $("#app").classList.add("hidden");
    $("#login").classList.remove("hidden");
    $("#signout").classList.add("hidden");
  }

  // ---------- analysis ----------
  function analyzeBuffer(buf) {
    $("#err").textContent = "";
    currentScenario = null;
    $("#intro").classList.add("hidden");
    var big = buf.byteLength > 75 * 1024 * 1024;
    $("#spin").textContent = big ? "Reading a large capture, this can take a moment. The command line tool is faster for files of this size." : "Reading the capture...";
    $("#spin").classList.remove("hidden");
    // Defer so the spinner paints before the parse runs.
    setTimeout(function () {
      try {
        var result = window.NetHawkEngine.analyze(buf);
        DATA = result;
        $("#spin").classList.add("hidden");
        $("#exports").classList.remove("hidden");
        render(result); updateHash();
      } catch (e) {
        $("#spin").classList.add("hidden");
        $("#intro").classList.remove("hidden");
        $("#err").textContent = String(e && e.message ? e.message : e);
      }
    }, 30);
  }
  function loadScenario(key, onDone) {
    var sc = SCENARIOS[key]; if (!sc) return;
    $("#err").textContent = "";
    fetch(sc.file).then(function (r) {
      if (!r.ok) throw new Error("could not load the capture");
      return r.arrayBuffer();
    }).then(function (buf) {
      try {
        var result = window.NetHawkEngine.analyze(buf);
        DATA = result; DATA_NAME = sc.name; currentScenario = key;
        $("#intro").classList.add("hidden"); $("#spin").classList.add("hidden"); $("#exports").classList.remove("hidden");
        render(result); updateHash();
        if (onDone) onDone();
      } catch (e) { $("#err").textContent = String(e && e.message ? e.message : e); }
    }).catch(function (e) { $("#err").textContent = String(e.message || e); });
  }
  function switchTab(tab) {
    Array.prototype.forEach.call(document.querySelectorAll(".nav button"), function (x) { if (x.getAttribute("data-tab") === tab) x.classList.add("active"); else x.classList.remove("active"); });
    Array.prototype.forEach.call(document.querySelectorAll(".panel"), function (x) { if (x.id === "p-" + tab) x.classList.add("active"); else x.classList.remove("active"); });
    currentTab = tab; updateHash();
  }
  function updateShareBtn() { var b = $("#copylink"); if (b) b.style.display = currentScenario ? "" : "none"; }
  function updateHash() {
    if (!currentScenario) { try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {} updateShareBtn(); return; }
    var parts = ["s=" + currentScenario, "t=" + currentTab];
    if (focusHost) parts.push("h=" + encodeURIComponent(focusHost));
    try { history.replaceState(null, "", "#" + parts.join("&")); } catch (e) {}
    updateShareBtn();
  }
  function applyHash() {
    var hash = (location.hash || "").replace(/^#/, ""); if (!hash) return false;
    var params = {}; hash.split("&").forEach(function (kv) { var i = kv.indexOf("="); if (i > 0) params[kv.slice(0, i)] = decodeURIComponent(kv.slice(i + 1)); });
    if (!params.s || !SCENARIOS[params.s]) return false;
    loadScenario(params.s, function () { if (params.t) switchTab(params.t); if (params.h) setFocus(params.h); });
    return true;
  }
  var DATA_NAME = "capture.pcap";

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

  // ---------- export ----------
  function download(name, text, type) {
    var blob = new Blob([text], { type: type || "text/plain" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url; a.download = name; document.body.appendChild(a); a.click();
    document.body.removeChild(a); setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }
  function exportJson() { if (DATA) download("nethawk-report.json", JSON.stringify(DATA, null, 2), "application/json"); }
  function exportIndicators() {
    if (!DATA) return;
    var set = {};
    (DATA.findings || []).forEach(function (f) {
      if (f.dst) set[f.dst] = 1;
      ["domain", "parent", "indicator", "host"].forEach(function (k) { if (f.evidence && f.evidence[k]) set[f.evidence[k]] = 1; });
    });
    (DATA.incidents || []).forEach(function (i) { (i.indicators || []).forEach(function (x) { if (x) set[x] = 1; }); });
    var lines = Object.keys(set).filter(Boolean).sort();
    var text = "# NetHawk indicators from " + DATA_NAME + "\n# " + lines.length + " indicators\n" + lines.join("\n") + "\n";
    download("nethawk-indicators.txt", text, "text/plain");
  }
  function exportHtml() {
    if (!DATA) return;
    fetch("app/styles.css").then(function (r) { return r.text(); }).then(function (css) {
      var clone = $("#dash").cloneNode(true);
      // a saved report has no script behind it: the controls go and the evidence stays open
      each(".nav, .keyhint, .controls, .ev-toggle, .focusbar", function (n) { n.parentNode.removeChild(n); }, clone);
      each(".evidence", function (n) { n.classList.remove("hidden"); }, clone);
      each(".note", function (n) { n.textContent = n.textContent.replace(/ Press a host.*$/, ""); }, clone);
      var doc = "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        + "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        + "<title>NetHawk report, " + esc(DATA_NAME) + "</title><style>" + css + "\n.panel{display:block!important;margin-bottom:48px}</style>"
        + "</head><body><div class='wrap'>" + clone.innerHTML + "</div></body></html>";
      download("nethawk-report.html", doc, "text/html");
    });
  }

  // ---------- wiring ----------
  window.addEventListener("load", function () {
    if (window.__nethawkWired) return;
    window.__nethawkWired = true;
    // login form
    var form = $("#login-form");
    if (form) form.addEventListener("submit", function (e) {
      e.preventDefault();
      signIn($("#username").value.trim(), $("#password").value);
    });
    try { if (sessionStorage.getItem(SESSION_KEY) === "1") { showApp(); applyHash(); } } catch (e) {}

    // dropzone
    var dz = $("#drop"), fi = $("#file");
    dz.addEventListener("click", function () { fi.click(); });
    dz.addEventListener("dragover", function (e) { e.preventDefault(); dz.classList.add("hot"); });
    dz.addEventListener("dragleave", function () { dz.classList.remove("hot"); });
    dz.addEventListener("drop", function (e) {
      e.preventDefault(); dz.classList.remove("hot");
      if (e.dataTransfer.files.length) { DATA_NAME = e.dataTransfer.files[0].name; e.dataTransfer.files[0].arrayBuffer().then(analyzeBuffer); }
    });
    fi.addEventListener("change", function () { if (fi.files.length) { DATA_NAME = fi.files[0].name; fi.files[0].arrayBuffer().then(analyzeBuffer); } });

    Array.prototype.forEach.call(document.querySelectorAll(".samp"), function (b) {
      b.addEventListener("click", function () { loadScenario(b.getAttribute("data-scenario")); });
    });
    $("#signout").addEventListener("click", signOut);
    $("#again").addEventListener("click", function () { DATA = null; currentScenario = null; $("#dash").innerHTML = ""; $("#exports").classList.add("hidden"); $("#intro").classList.remove("hidden"); $("#err").textContent = ""; updateHash(); });
    $("#dl-json").addEventListener("click", exportJson);
    $("#dl-ioc").addEventListener("click", exportIndicators);
    $("#dl-html").addEventListener("click", exportHtml);
    var cl = $("#copylink");
    if (cl) cl.addEventListener("click", function () {
      try { navigator.clipboard.writeText(location.href); var t = cl.textContent; cl.textContent = "Copied"; setTimeout(function () { cl.textContent = t; }, 1200); } catch (e) {}
    });

    document.addEventListener("keydown", function (e) {
      var tag = e.target && e.target.tagName ? e.target.tagName.toLowerCase() : "";
      if (tag === "input" || tag === "textarea") return;
      if (!DATA || $("#app").classList.contains("hidden")) return;
      if (e.key === "Escape") { if (focusHost) { setFocus(focusHost); e.preventDefault(); } return; }
      if (e.key === "ArrowDown") { moveFocus(1); e.preventDefault(); return; }
      if (e.key === "ArrowUp") { moveFocus(-1); e.preventDefault(); return; }
      if (e.key >= "1" && e.key <= "5") { switchTab(["inc", "find", "flow", "net", "traf"][+e.key - 1]); e.preventDefault(); return; }
    });

    // The tour walks through a result, so when none is on the screen it opens the first sample and then starts.
    document.addEventListener("click", function (e) {
      var b = e.target.closest && e.target.closest("[data-tour]");
      if (!b || DATA) return;
      e.preventDefault(); e.stopImmediatePropagation();
      showApp();
      loadScenario("incident", function () { b.click(); });
    }, true);

    // Optional preview mode: render a supplied analysis without a file.
    if (window.NETHAWK_PREVIEW) {
      showApp();
      DATA_NAME = window.NETHAWK_PREVIEW.__name || "sample.pcap";
      $("#exports").classList.remove("hidden");
      $("#intro").classList.add("hidden");
      render(window.NETHAWK_PREVIEW);
    }
  });
})();
