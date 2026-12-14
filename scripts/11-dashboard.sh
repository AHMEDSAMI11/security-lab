#!/usr/bin/env bash
# =============================================================================
#  11-dashboard.sh :: turn Suricata's eve.json into a standalone HTML dashboard
#  plus a light JSON summary and a MITRE ATT&CK coverage view.
#
#  Usage:  11-dashboard.sh [path/to/eve.json]
#  Default source: $SURICATA_EVE   Output: reports/dashboard-<ts>.html|.json
# =============================================================================
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

EVE="${1:-${SURICATA_EVE}}"
[[ -f "${EVE}" ]] || die "eve.json not found: ${EVE} (start Suricata or pass a path)"

HTML="${REPORTS_DIR}/dashboard-$(timestamp).html"
JSON="${REPORTS_DIR}/dashboard-$(timestamp).json"
hdr "Building dashboard from ${EVE}"

python3 - "${EVE}" "${HTML}" "${JSON}" <<'PY'
import json, sys, html
from collections import Counter
from datetime import datetime

src, out_html, out_json = sys.argv[1], sys.argv[2], sys.argv[3]

events = []
with open(src, errors="replace") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except ValueError:
            continue

alerts = [e for e in events if e.get("event_type") == "alert"]
sig, srcs, dsts, sev, tech = Counter(), Counter(), Counter(), Counter(), Counter()
recent = []
for e in alerts:
    a = e.get("alert", {})
    signature = a.get("signature", "?")
    sig[signature] += 1
    if e.get("src_ip"):  srcs[e["src_ip"]] += 1
    if e.get("dest_ip"): dsts[e["dest_ip"]] += 1
    sev[a.get("severity", 0)] += 1
    for m in a.get("metadata", []) or []:
        if isinstance(m, str) and m.startswith("mitre_technique_id"):
            for t in m.split()[1:]:
                if t.startswith("T"):
                    tech[t] += 1
    recent.append((e.get("timestamp", ""), e.get("src_ip", ""), e.get("dest_ip", ""),
                   signature, a.get("signature_id", ""), a.get("severity", "")))

TACTICS = {
    "T1595": "Reconnaissance", "T1592": "Reconnaissance", "T1590": "Reconnaissance",
    "T1018": "Discovery", "T1046": "Discovery",
    "T1110": "Credential Access", "T1557": "Credential Access",
    "T1078": "Defense Evasion", "T1055": "Defense Evasion",
    "T1021": "Lateral Movement", "T1210": "Lateral Movement", "T1570": "Lateral Movement",
    "T1059": "Execution", "T1203": "Execution",
    "T1048": "Exfiltration", "T1041": "Exfiltration",
    "T1071": "Command and Control", "T1572": "Command and Control", "T1573": "Command and Control",
    "T1505": "Persistence", "T1543": "Persistence", "T1190": "Initial Access",
}
def tactic_of(t):
    return TACTICS.get(t) or TACTICS.get(t.split(".")[0]) or "Other"

tactic = Counter()
for t, c in tech.items():
    tactic[tactic_of(t)] += c

def esc(x):
    return html.escape(str(x))

def bars(counter, limit=15):
    if not counter:
        return "<p class='muted'>no data</p>"
    top = counter.most_common(limit)
    mx = max(c for _, c in top) or 1
    rows = []
    for name, c in top:
        width = int(40 * c / mx)
        rows.append(
            f"<tr><td class='k'>{esc(name)}</td>"
            f"<td class='bar'><span style='width:{width}%'></span></td>"
            f"<td class='n'>{c}</td></tr>")
    return "<table class='bars'>" + "".join(rows) + "</table>"

recent_rows = "".join(
    f"<tr><td>{esc(ts)}</td><td>{esc(s)}</td><td>{esc(d)}</td>"
    f"<td>{esc(sg)}</td><td>{esc(sid)}</td><td>{esc(sv)}</td></tr>"
    for ts, s, d, sg, sid, sv in recent[-50:][::-1])

tactic_rows = "".join(
    f"<tr><td>{esc(t)}</td><td class='n'>{c}</td></tr>"
    for t, c in tactic.most_common())

tech_rows = "".join(
    f"<tr><td>{esc(t)}</td><td>{esc(tactic_of(t))}</td><td class='n'>{c}</td></tr>"
    for t, c in tech.most_common())

generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>security-lab :: Suricata dashboard</title>
<style>
 body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}}
 header{{background:#12161d;border-bottom:1px solid #263043;padding:18px 28px}}
 h1{{margin:0;font-size:20px}} h2{{font-size:15px;color:#9fb3d1;margin:22px 0 6px}}
 .muted{{color:#7b8598}}
 .wrap{{padding:20px 28px}}
 .cards{{display:flex;gap:14px;flex-wrap:wrap;margin-top:12px}}
 .card{{background:#161b24;border:1px solid #263043;border-radius:10px;padding:14px 18px;min-width:120px}}
 .card .v{{font-size:26px;font-weight:700}} .card .l{{font-size:12px;color:#8b9ab5;text-transform:uppercase;letter-spacing:.06em}}
 table{{border-collapse:collapse;width:100%;background:#161b24;border:1px solid #263043;border-radius:8px;overflow:hidden}}
 th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid #1e2531;font-size:13px}}
 th{{background:#1b2130;color:#9fb3d1;font-weight:600}}
 tr:last-child td{{border-bottom:none}}
 .n{{text-align:right;width:60px}} .k{{width:45%}}
 .bars td.bar{{width:40%}} .bars span{{display:block;height:12px;background:linear-gradient(90deg,#3b82f6,#22d3ee);border-radius:6px}}
 code{{background:#0b0e13;padding:2px 5px;border-radius:4px}}
</style></head><body>
<header><h1>security-lab &middot; Suricata dashboard</h1>
<div class="muted">source <code>{esc(src)}</code> &middot; generated {generated}</div></header>
<div class="wrap">
 <div class="cards">
  <div class="card"><div class="v">{len(events)}</div><div class="l">events</div></div>
  <div class="card"><div class="v">{len(alerts)}</div><div class="l">alerts</div></div>
  <div class="card"><div class="v">{len(sig)}</div><div class="l">signatures</div></div>
  <div class="card"><div class="v">{len(srcs)}</div><div class="l">source IPs</div></div>
  <div class="card"><div class="v">{len(tech)}</div><div class="l">ATT&amp;CK techniques</div></div>
 </div>

 <h2>Alerts by signature</h2>{bars(sig)}
 <h2>Top source IPs</h2>{bars(srcs)}
 <h2>Top destination IPs</h2>{bars(dsts)}

 <h2>MITRE ATT&amp;CK &mdash; tactic coverage</h2>
 <table><thead><tr><th>Tactic</th><th>Alerts</th></tr></thead><tbody>{tactic_rows or "<tr><td class='muted'>no MITRE metadata in alerts</td><td></td></tr>"}</tbody></table>

 <h2>MITRE ATT&amp;CK &mdash; techniques</h2>
 <table><thead><tr><th>Technique</th><th>Tactic</th><th>Alerts</th></tr></thead><tbody>{tech_rows or "<tr><td class='muted'>none</td><td></td><td></td></tr>"}</tbody></table>

 <h2>Recent alerts (latest 50)</h2>
 <table><thead><tr><th>time</th><th>src</th><th>dst</th><th>signature</th><th>sid</th><th>sev</th></tr></thead>
 <tbody>{recent_rows or "<tr><td class='muted'>no alerts</td><td></td><td></td><td></td><td></td><td></td></tr>"}</tbody></table>
</div></body></html>
"""
with open(out_html, "w") as fh:
    fh.write(doc)

summary = {
    "generated": generated,
    "events": len(events),
    "alerts": len(alerts),
    "signatures": sig.most_common(),
    "techniques": tech.most_common(),
    "tactics": tactic.most_common(),
    "top_sources": srcs.most_common(10),
    "top_destinations": dsts.most_common(10),
}
with open(out_json, "w") as fh:
    json.dump(summary, fh, indent=2)
print(f"events={len(events)} alerts={len(alerts)} signatures={len(sig)} techniques={len(tech)}")
PY

ok "dashboard: ${HTML}"
ok "summary:   ${JSON}"
