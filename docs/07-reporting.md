# 07 · Reporting & dashboard

Three outputs, all generated from artifacts already on disk:

| Target | Command | Output |
|--------|---------|--------|
| Markdown | `make report` | `reports/pentest-report-<ts>.md` |
| HTML/PDF | `make report-html` | `reports/pentest-report-<ts>.html` / `.pdf` |
| IDS dashboard | `make dashboard` | `reports/dashboard-<ts>.html` / `.json` |

## Markdown report

`scripts/07-report.sh` stitches together the evidence: the nmap
service table, the hydra log path, the newest pcap + its SHA256, the Wireshark
filters to reproduce, and the purple-team PASS/FAIL table. Complete the narrative
sections by hand before sharing.

## HTML / PDF

`scripts/12-report-html.sh` converts the Markdown to a standalone HTML file.
It uses `pandoc` when available and otherwise falls back to a **built-in
renderer** (headings, tables, code blocks, lists) so no extra packages are
required.

```bash
make report-html                      # newest report
make report-html MD=reports/pentest-report-20261213-120000.md
```

A PDF is produced automatically if one of these is installed:
`pandoc` + LaTeX, `weasyprint`, or `wkhtmltopdf`. Otherwise you get HTML and a
warning — nothing breaks.

## Suricata dashboard + ATT&CK coverage

`scripts/11-dashboard.sh` reads Suricata's `eve.json` (stdlib `python3`, **no
`jq` needed**) and emits a dark-theme HTML dashboard with:

- event/alert/signature/source counters,
- alerts-by-signature and top-talker bar charts,
- a **MITRE ATT&CK** view (tactic coverage + per-technique counts) derived from
  each rule's `mitre_technique_id` metadata,
- the latest 50 alerts.

```bash
make dashboard                                  # uses $SURICATA_EVE
make dashboard EVE=/var/log/suricata/eve.json
```

A machine-readable `dashboard-<ts>.json` summary is written alongside the HTML
for piping into a SIEM.

> The dashboard is generated artifacts: `reports/dashboard-*` and the HTML/PDF
> outputs are git-ignored, so `make clean` won't lose anything tracked.
