# 08 — The web GUI (control room)

`make gui` starts a **zero-dependency web GUI** over the exact same scripts the
`make` targets run. Nothing about the CLI changes: `make recon` keeps working,
and the GUI just becomes a second front-end over `scripts/`.

```bash
make gui                       # http://127.0.0.1:8000
make gui PORT=8888             # different port
sudo make gui                  # needed only for IDS actions (start/stop, logs)
```

Requirements: **python3 only** (stdlib — no pip install, no node, no build step).

## What you get

| Tab | What it does |
|-----|--------------|
| **Dashboard** | Resolved lab state (target, lab net, attacker iface/IP, gateway, scope, SSH target, Suricata, tools) + one card per `make` phase with inline parameters and the equivalent CLI command on every card. |
| **Terminal** | The selected job streams **live over SSE**: same `[+] [!] [x]` markers as the CLI, ok/warn/err counters, duration, exit code, **Stop job**, and the log file it tees to (`logs/gui-*.log`). |
| **Detection** | Suricata running/pids, `fast.log` tail, `eve.json` alert summary grouped by SID (count + last seen), start/stop/install buttons. |
| **Config** | Edit `lab.conf` (validated: IPs, CIDRs, ints, booleans, path sanity) and `scope.txt`, with a **live safety-guard preview** before you save. Writes preserve the file's comments and the `${VAR:-default}` override form. |
| **Files** | Browse `logs/ captures/ analysis/ reports/` and read any artifact without leaving the page. |

## Safety model (the GUI does NOT weaken anything)

1. **The shell guard still runs.** Every attack module is executed as
   `make <target>`, so `scripts/lib.sh` re-checks `LAB_NET`, the RFC1918 rule
   and `scope.txt` for every single run — exactly like the CLI.
2. **The typed YES gate moves to the browser.** Attack cards open a modal that
   requires literally typing `YES`; the server then runs that script with
   `ASSUME_YES=1` so the browser confirmation *replaces* the terminal prompt.
   The server refuses attack runs whose body does not carry `confirm: "YES"`.
3. **Loopback by default.** The server binds `127.0.0.1` and refuses any other
   address unless `GUI_ALLOW_REMOTE=1` — do not expose an attack launcher.
4. **Parameter whitelisting.** Module parameters are matched against
   `[A-Za-z0-9_./:@&=?+%-]`, numbers must be numeric, and they are passed as
   environment variables / make vars — never interpolated into a shell string.
5. **Read-only file access.** The file viewer resolves paths and only serves
   files under `logs/ captures/ analysis/ reports/` plus the two configured IDS
   log paths. `../` traversal is refused (tested).
6. **One job at a time.** A second `POST /api/run` while a job is running is
   rejected with 409-style error instead of overlapping attacks.

## Module ↔ GUI mapping

Every card maps 1:1 to a `make` target:

`preflight` `suricata-install` `recon` `smb-enum` `ftp-enum` `brute` `arpspoof`
`web` `exploit` `capture` `analyze` `suggest` `validate` `detect-arp`
`detect-start` `detect-stop` `report` `report-html` `dashboard` `run`

Adding a new module to the GUI is one dict in `module_catalog()` in
`gui/serve.py` (see `CONTRIBUTING.md`).

## Why SSE and not WebSockets?

Server-Sent Events need no dependencies, survive proxies, auto-reconnect in the
browser, and one-way output streaming is all a job runner needs. The stream
replays the last 600 lines on attach, heartbeats every 2s, and sends an
`exit` event with the exit code before closing.

## Troubleshooting

- **"value not configured and no interactive terminal"** — the GUI never
  prompts; set `TARGET_IP` (and friends) in the **Config** tab or run
  `make setup` once.
- **IDS buttons fail / logs unreadable** — those need root: `sudo make gui`,
  or give the `suricata` log files group-read.
- **Page can't reach the API** — you opened a stale tab; the server prints its
  real URL on startup.
