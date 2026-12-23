"""Render an Analysis as text, json, or a standalone HTML dashboard."""
from __future__ import annotations

import html
import json
import textwrap
import time
from typing import List

from .models import Analysis, Incident

_COLORS = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "green": "\033[32m", "teal": "\033[36m", "yellow": "\033[33m",
    "red": "\033[31m", "bred": "\033[1;31m",
}
_SEV_COLOR = {"critical": "bred", "high": "red", "medium": "yellow", "low": "teal", "info": "dim"}


def _c(key: str, on: bool) -> str:
    return _COLORS.get(key, "") if on else ""


def _clock(ts: float) -> str:
    if not ts:
        return "--:--:--"
    return time.strftime("%H:%M:%S", time.gmtime(ts))


def _duration(seconds: float) -> str:
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h {m}m {s}s"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


# ------------------------------- text -------------------------------

def _wrapped(text: str, indent: int, width: int) -> List[str]:
    """Whole words on each line when the text goes to a terminal, one long line when it goes to a file."""
    if width <= indent + 20:
        return [" " * indent + text]
    pad = " " * indent
    return textwrap.wrap(text, width, initial_indent=pad, subsequent_indent=pad,
                         break_long_words=False, break_on_hyphens=False)


def format_text(a: Analysis, use_color: bool = False, width: int = 0) -> str:
    on = use_color
    out: List[str] = []
    reset = _c("reset", on)

    out.append(f"{_c('bold', on)}NetHawk report{reset}")
    out.append(f"capture   {a.path}")
    started = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(a.first_ts)) if a.first_ts else "unknown"
    out.append(f"packets   {a.packet_count}    flows {len(a.flows)}    "
               f"duration {_duration(a.duration)}    started {started}")
    out.append(f"hosts     {len(a.hosts_internal)} internal, {len(a.hosts_external)} external")
    out.append("")

    if a.host_scores:
        out.append(f"{_c('bold', on)}Top risk hosts{reset}")
        for host, score in sorted(a.host_scores.items(), key=lambda kv: kv[1], reverse=True)[:10]:
            color = "bred" if score >= 70 else "yellow" if score >= 40 else "teal"
            out.append(f"  {_c(color, on)}{score:>3}{reset}  {host}")
        out.append("")

    if a.incidents:
        out.append(f"{_c('bold', on)}Incidents{reset}")
        for i, inc in enumerate(a.incidents, 1):
            out.extend(_incident_text(i, inc, on, width))

    out.append(f"{_c('bold', on)}All findings ({len(a.findings)}){reset}")
    if not a.findings:
        out.append(f"  {_c('green', on)}No suspicious activity detected.{reset}")
    for f in a.findings:
        sc = _SEV_COLOR.get(f.severity, "dim")
        dst = f" -> {f.dst}" if f.dst else ""
        out.append(f"  {_c(sc, on)}{f.severity.upper():<8}{reset} {f.category:<18} {f.src}{dst}  {f.title}")
        out.extend(f"{_c('dim', on)}{line}{reset}" for line in _wrapped(f.detail, 11, width))
        if f.mitre:
            ids = ", ".join(f"{m['id']} {m['name']}" for m in f.mitre)
            out.append(f"           {_c('dim', on)}ATT&CK: {ids}{reset}")
    return "\n".join(out)


def _incident_text(index: int, inc: Incident, on: bool, width: int = 0) -> List[str]:
    reset = _c("reset", on)
    conf_color = "bred" if inc.confidence >= 70 else "yellow" if inc.confidence >= 45 else "teal"
    lines = [
        f"  {_c('bold', on)}[{index}] {inc.host}{reset}  {inc.hypothesis}  "
        f"{_c(conf_color, on)}confidence {inc.confidence}%{reset}"
    ]
    if inc.summary:
        lines.extend(f"{_c('dim', on)}{line}{reset}" for line in _wrapped(inc.summary, 6, width))
    if inc.timeline:
        lines.append("      timeline:")
        for ev in inc.timeline:
            lines.append(f"        {_c('teal', on)}{_clock(ev.ts)}{reset}  {ev.text}")
    lines.append("")
    return lines


# ------------------------------- json -------------------------------

def format_json(a: Analysis, version: str) -> str:
    payload = {"tool": "nethawk", "version": version}
    payload.update(a.to_dict())
    return json.dumps(payload, indent=2)


# ------------------------------- html -------------------------------

_CSS = """
:root{color-scheme:light;--bg:#ffffff;--raised:#eef2f5;--line:#d3dce2;--text:#11202c;--dim:#43535f;--accent:#1d5aa0;
--critical:#a8241b;--high:#ab480a;--medium:#80580d;--low:#1b6847;--good:#1b6847}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{width:min(1160px,100% - 40px);margin:0 auto;padding:40px 0 56px}
h1,h2,h3,p,dl,dd,ul{margin:0}
ul{padding:0;list-style:none}
h1,h2,h3{font-weight:600;line-height:1.3}
h1{font-size:30px;overflow-wrap:anywhere}
h2{font-size:18px;margin-bottom:10px}
h3{font-size:18px}
.sub{margin:4px 0 32px;color:var(--dim)}
.result{display:grid;grid-template-columns:264px minmax(0,1fr);gap:48px;align-items:start;margin-bottom:44px}
.facts{border-top:1px solid var(--line);margin-bottom:36px}
.facts div{display:flex;justify-content:space-between;gap:16px;padding:9px 0;border-bottom:1px solid var(--line)}
.facts dt{color:var(--dim)}
.facts dd{font-weight:600;text-align:right;font-variant-numeric:tabular-nums}
.facts dd span{display:block}
table{width:100%;border-collapse:collapse;font-size:15px}
th,td{padding:11px 16px 11px 0;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--dim);font-weight:400;font-size:14px}
.hosts td:last-child{padding-right:0;text-align:right;font-weight:600}
.bar{height:6px;margin-top:7px;background:var(--line)}
.bar span{display:block;height:100%}
.inc{margin-top:24px;padding:24px;background:var(--raised)}
.inc:first-of-type{margin-top:0}
.head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:4px 24px}
.sure,.sev{font-weight:600}
.kind{white-space:nowrap}
.summary{margin-top:12px;color:var(--dim)}
.tl{margin-top:18px;border-top:1px solid var(--line)}
.tl li{display:grid;grid-template-columns:88px minmax(0,1fr);padding:8px 0;border-bottom:1px solid var(--line)}
.tl .t{color:var(--accent);font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto}
.muted{color:var(--dim)}
.foot{margin-top:44px;padding-top:18px;border-top:1px solid var(--line);color:var(--dim);font-size:15px}
@media (max-width:860px){.result{grid-template-columns:minmax(0,1fr);gap:36px}}
@media print{:root{color-scheme:light;--bg:#fff;--raised:#fff;--line:#d3dce2;--text:#11202c;--dim:#43535f;--accent:#1d5aa0;
--critical:#a8241b;--high:#ab480a;--medium:#80580d;--low:#1b6847;--good:#1b6847}}
"""

_SEV_CSSVAR = {"critical": "--critical", "high": "--high", "medium": "--medium", "low": "--low", "info": "--dim"}

_KIND = {
    "port_scan": "Port scan", "external_fanout": "Fan out", "dns_tunnel": "DNS tunnel",
    "dga": "Failed lookups", "beacon": "Beacon", "exfil": "Large upload",
    "cleartext_creds": "Clear text credentials", "cleartext_protocol": "Clear text service",
    "long_connection": "Long connection", "rare_user_agent": "Automation agent", "ioc": "Known indicator",
}


def _score_color(score: int) -> str:
    return "--critical" if score >= 70 else "--medium" if score >= 40 else "--low"


def _conf_color(conf: int) -> str:
    return "--critical" if conf >= 70 else "--medium" if conf >= 45 else "--low"


def format_html(a: Analysis, version: str) -> str:
    e = html.escape
    started = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(a.first_ts)) if a.first_ts else "at an unknown time"
    sev_counts = {}
    for f in a.findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    parts = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
             "<meta name='viewport' content='width=device-width,initial-scale=1'>",
             f"<title>NetHawk report, {e(a.path)}</title><style>{_CSS}</style></head><body><div class='wrap'>",
             f"<h1>{e(a.path)}</h1><p class='sub'>Capture started {e(started)}</p>",
             "<div class='result'><div><dl class='facts'>"]

    levels = [(s, sev_counts[s]) for s in _SEV_CSSVAR if sev_counts.get(s)]
    found = "".join(f"<span style='color:var({_SEV_CSSVAR[s]})'>{n} {s}</span>" for s, n in levels)
    for name, value in [
        ("Packets", f"{a.packet_count:,}"),
        ("Conversations", str(len(a.flows))),
        ("Duration", e(_duration(a.duration))),
        ("Hosts inside", str(len(a.hosts_internal))),
        ("Hosts outside", str(len(a.hosts_external))),
        ("Incidents", str(len(a.incidents))),
        ("Findings", found or "<span style='color:var(--good)'>None</span>"),
    ]:
        parts.append(f"<div><dt>{name}</dt><dd>{value}</dd></div>")
    parts.append("</dl>")

    if a.host_scores:
        parts.append("<h2>Hosts by risk</h2><table class='hosts'>")
        for host, score in sorted(a.host_scores.items(), key=lambda kv: kv[1], reverse=True):
            parts.append(f"<tr><td>{e(host)}<div class='bar'><span style='width:{min(100, score)}%;"
                         f"background:var({_score_color(score)})'></span></div></td><td>{score}</td></tr>")
        parts.append("</table>")
    parts.append("</div><div>")

    if not a.incidents:
        parts.append("<p class='muted'>No incident in this capture.</p>")
    for inc in a.incidents:
        # the summary opens with the host, the hypothesis and the confidence, which stand right above it
        words = inc.summary.split("%). ", 1)[-1] if inc.summary else ""
        parts.append(f"<section class='inc'><div class='head'><h3>{e(inc.host)}</h3>"
                     f"<span class='sure' style='color:var({_conf_color(inc.confidence)})'>"
                     f"Confidence {inc.confidence}%</span></div><p>{e(inc.hypothesis)}</p>")
        if words:
            parts.append(f"<p class='summary'>{e(words)}</p>")
        if inc.timeline:
            parts.append("<ul class='tl'>")
            for ev in inc.timeline:
                parts.append(f"<li><span class='t'>{_clock(ev.ts)}</span><span>{e(ev.text)}</span></li>")
            parts.append("</ul>")
        parts.append("</section>")
    parts.append("</div></div>")

    parts.append("<h2>All findings</h2>")
    if a.findings:
        parts.append("<div class='scroll'><table><tr><th>Severity</th><th>Kind</th><th>Source</th>"
                     "<th>Target</th><th>ATT&amp;CK</th><th>Detail</th></tr>")
        for f in a.findings:
            att = " ".join(m["id"] for m in f.mitre)
            parts.append(
                f"<tr><td><span class='sev' style='color:var({_SEV_CSSVAR.get(f.severity, '--dim')})'>"
                f"{e(f.severity.capitalize())}</span></td>"
                f"<td class='kind'>{e(_KIND.get(f.category, f.category))}</td><td>{e(f.src)}</td><td>{e(f.dst or '')}</td>"
                f"<td class='muted'>{e(att)}</td>"
                f"<td class='muted'>{e(f.detail)}</td></tr>")
        parts.append("</table></div>")
    else:
        parts.append("<p class='muted'>Nothing suspicious was found.</p>")

    parts.append(f"<p class='foot'>Read by NetHawk {e(version)}. Use it only on captures from systems "
                 "you own or have written permission to test.</p>")
    parts.append("</div></body></html>")
    return "".join(parts)
