<div align="center">

<img src="docs/assets/banner.png" alt="security-lab — offensive + defensive lab framework" width="960">

# security-lab

**A config-driven offensive + defensive lab framework — attack, capture, then *prove the IDS caught it*.**

[![CI](https://github.com/AHMEDSAMI11/security-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/AHMEDSAMI11/security-lab/actions/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/bats-65%20passing-3fb950)](#verification)
[![shellcheck](https://img.shields.io/badge/shellcheck-clean-3fb950)](#verification)
[![Suricata](https://img.shields.io/badge/Suricata-7.x%20%7C%208.x-e34f26)](suricata/local.rules)
[![License](https://img.shields.io/badge/use-authorized%20lab%20only-critical)](README.md#license--ethics)

[**Quick start**](#quick-start) · [**Kill chain**](#the-kill-chain--detection-map) · [**Screenshots**](#screenshots) · [**Docs**](docs/)

</div>

---

A self-contained **offensive + defensive lab framework** for a Kali ⇄ Metasploitable
pair on an isolated host-only network. It runs a realistic kill chain
(recon → brute force → ARP-spoof MITM → SMB/FTP enumeration → exploitation → web
testing), captures the traffic, auto-analyses the pcap, and then **proves that
Suricata detected every step** (purple-team loop). One `lab.conf` drives
everything — **no IP is ever hard-coded**. A **zero-dependency web GUI**
(`make gui`) drives the whole framework from the browser.

> **Scope & safety.** Everything is gated by a hard-coded guard in
> `scripts/lib.sh` that refuses any target outside `LAB_NET` and any
> non-RFC1918 address, **plus** an explicit `scope.txt` allowlist and a typed
> `YES` confirmation. Attacks stay on the lab wire.

---

## Why this is more than the original exercise

| Original exercise | This framework |
|---|---|
| Copy-pasted one-off commands | One config file drives every script |
| No safety rails | RFC1918 guard **plus** a `scope.txt` allowlist + typed YES gate |
| Manual Wireshark filtering | `make analyze` auto-produces a protocol/conv/SSH report |
| Hand-typed Suricata rule | 20 MITRE-tagged rules + an out-of-band ARP detector |
| "Did it work?" by eyeballing | `make validate` runs the attack **and** confirms the detection fired |
| Ad-hoc notes | `make report` / `make report-html` / `make dashboard` emit evidence |
| Manual exploit hunting | `make suggest` (searchsploit) + `make exploit` (Metasploit modules) |
| Nothing for web apps | `make web` (whatweb/nikto/gobuster/ffuf/sqlmap) |
| Nothing for SMB/FTP | `make smb-enum` / `make ftp-enum` (new enumeration modules) |
| Terminal-only operation | `make gui` — browser control room with a live terminal, config editor and detection center |

---

## Layout

```
security-lab/
├── lab.conf                 # ← edit me: IPs, interface, ports
├── Makefile                 # one target per phase
├── scripts/
│   ├── lib.sh               # shared helpers + SAFETY GUARD
│   ├── 00-preflight.sh      # verify wiring before anything
│   ├── 01-recon.sh          # discovery + nmap -sS -sV -O + vuln
│   ├── 02-brute.sh          # hydra SSH brute force
│   ├── 03-arpspoof.sh       # ARP spoof MITM (+ auto ARP restore)
│   ├── 04-capture.sh        # tcpdump start/stop/run
│   ├── 05-analyze-pcap.sh   # tshark analysis → evidence file
│   ├── 06-purple-validate.sh# attack → confirm the detection fired
│   ├── 07-report.sh         # build Markdown report
│   ├── 08-exploit.sh        # run a Metasploit resource script (RCE)
│   ├── 09-suggest.sh        # searchsploit suggestions from the nmap scan
│   ├── 10-web.sh            # whatweb/nikto/gobuster/ffuf (+sqlmap)
│   ├── 11-dashboard.sh      # eve.json → HTML dashboard + ATT&CK coverage
│   ├── 12-report-html.sh    # Markdown report → HTML/PDF
│   ├── 13-smb-enum.sh       # SMB enumeration (NetBIOS, shares, enum4linux, NSE)
│   ├── 14-ftp-enum.sh       # FTP enumeration (+ BRUTE=1 hydra stage)
│   ├── detect-arp.sh        # out-of-band ARP-spoof detector
│   └── run-all.sh           # the whole chain, end to end
├── gui/                     # zero-dependency web GUI (make gui)
│   ├── serve.py             # stdlib HTTP server + job manager + SSE
│   └── static/              # dashboard UI (vanilla HTML/CSS/JS)
├── exploits/                # Metasploit .rc modules (vsftpd, Samba, IRC, ...)
├── suricata/
│   ├── local.rules          # custom detections (MITRE tagged)
│   ├── local-arp.rules      # optional ARP rule (only where the build allows it)
│   └── install-suricata.sh  # install + deploy + config test
├── tests/                   # bats suite + fixtures (runs in CI)
├── docker/                  # self-contained target image + compose
├── docs/                    # deep-dive playbooks (see below)
├── captures/  analysis/  reports/  logs/   # generated
└── wordlists/pass.txt, dirs.txt
```

---

## Quick start

```bash
cd ~/security-lab

# 1. one-time interactive setup — it PROMPTS you for the target IP.
#    (no IP is hard-coded anywhere)
make setup

#    Prefer no wizard? Just run a phase and it prompts on the spot, or
#    pass values inline:
#      TARGET_IP=10.10.10.5 make recon
#      TARGET_IP=10.10.10.5 LAB_IFACE=eth0 make brute

# 2. verify wiring (interface up, target reachable, tooling present)
make preflight

# 3. install & start the IDS
make suricata-install
make detect-start        # sudo suricata -i <iface> -c ... -D
make detect-logs         # tail fast.log in another terminal

# 4. run the chain
make recon              # discovery + scans
make suggest            # Exploit-DB matches for what was found
make capture ACT=start  # tcpdump up
make brute              # hydra
make arpspoof DUR=30 SNIFF=1
make capture ACT=stop
make analyze            # pcap → evidence

# 5. exploitation track (isolated lab only)
make exploit NAME=list                    # list Metasploit modules
make exploit NAME=vsftpd_234_backdoor     # run one against the target
make web                                  # whatweb/nikto/gobuster (+SQLMAP_URL=...)
make smb-enum                             # SMB shares/users (new)
make ftp-enum                             # FTP anonymous access (new; BRUTE=1 adds hydra)

# 6. purple loop: attack AND confirm detection
make validate T=all
make detect-arp SECS=15  # standalone ARP-spoof check (Suricata can't alert on ARP)

# 7. report + dashboard
make report              # Markdown
make report-html         # HTML (and PDF where an engine is installed)
make dashboard           # eve.json → HTML dashboard + ATT&CK coverage

# 8. the same thing from a browser (zero dependencies)
make gui                 # http://127.0.0.1:8000 — dashboard, live terminal,
                         # detection center, config editor, file viewer
```

Everything in one shot: `make run`.

---

## The kill chain → detection map

| Step | Script | Detected by | ATT&CK |
|------|--------|-------------|--------|
| SYN sweep | `01-recon.sh` | sid 1000001 / 1000007 | T1595.001 |
| FIN/XMAS scan | `01-recon.sh` | sid 1000005 / 1000006 | T1595.002 |
| ICMP discovery | `01-recon.sh` | sid 1000004 | T1018 |
| SSH brute / spray | `02-brute.sh` | sid 1000002 / 1000008 | T1110.001/.003 |
| **ARP spoof (MITM)** | `03-arpspoof.sh` | `scripts/detect-arp.sh` (sid 1000003 where the build allows `alert arp`) | T1557.002 |
| Telnet usage | any | sid 1000009 | T1021.004 |
| SMB access / exploit | any | sid 1000010 / 1000020 | T1021.002 / T1210 |
| Reverse shell / meterpreter | `08-exploit.sh` | sid 1000011 / 1000012 | T1059 / T1055 |
| Web scanners / webshell | `10-web.sh` | sid 1000013 / 1000014 / 1000015 | T1190 / T1595 / T1505.003 |
| **SMB enumeration** | `13-smb-enum.sh` | sid 1000010 / 1000020 | T1021.002 / T1210 |
| **FTP enumeration / brute** | `14-ftp-enum.sh` | sid 1000021 (530-failure burst) | T1110.001 |
| Tunneling / exfiltration | any | sid 1000016–1000019 | T1071.004 / T1572 / T1048 / T1041 |

> **Why ARP is special.** Suricata 7.x/8.x reject `alert arp` at load time
> (ARP is not an app-layer protocol), so `local.rules` never contains it.
> `scripts/detect-arp.sh` watches ARP independently and is what the purple loop
> checks for the MITM step. The rule still ships as `suricata/local-arp.rules`
> and is auto-deployed by `install-suricata.sh` only on builds that accept it.

See `docs/` for the full narrative and `docs/05-purple-validation.md` for how the
detection-proof loop works.

---

## Screenshots

Real output, captured from a running framework (no mock-ups).

**Web GUI — the control room (`make gui`): every phase as a card, guard + scope status up top**

<img src="docs/assets/shot-gui-dashboard.png" alt="GUI dashboard" width="900">

**Web GUI — live terminal with a real run streaming through SSE (counters + exit code)**

<img src="docs/assets/shot-gui-terminal.png" alt="GUI live terminal" width="900">

**Web GUI — detection center (Suricata status, fast.log tail, eve.json alert summary)**

<img src="docs/assets/shot-gui-detection.png" alt="GUI detection center" width="900">

**Web GUI — lab.conf / scope.txt editor with a live safety-guard preview**

<img src="docs/assets/shot-gui-config.png" alt="GUI config editor" width="900">

**One command surface — every phase is a `make` target**

<img src="docs/assets/shot-make-help.png" alt="make help" width="820">

**Exploitation track — Metasploit resource modules you can run by name**

<img src="docs/assets/shot-exploit-modules.png" alt="make exploit NAME=list" width="780">

**Out-of-band ARP-spoof detector** (Suricata 7/8 cannot load `alert arp`)

<img src="docs/assets/shot-arp-detector.png" alt="detect-arp.sh" width="820">

**Suricata dashboard — events, alerts, and MITRE ATT&CK coverage**

<img src="docs/assets/shot-dashboard.png" alt="make dashboard" width="900">

**Evidence report — Markdown → HTML/PDF (built-in renderer, no pandoc needed)**

<img src="docs/assets/shot-report.png" alt="make report-html" width="760">

**Test suite — the guards, scope gate and analysis pipeline are all covered**

<img src="docs/assets/shot-tests.png" alt="bats tests" width="640">

---

## Configuration reference (lab.conf)

Values are resolved in this order: **interactive prompt → environment variable
→ `lab.conf`**. So `make setup` stores your choices, `TARGET_IP=… make recon`
overrides for one command, and nothing is hard-coded.

| Key | Meaning |
|-----|---------|
| `LAB_IFACE` | attacker NIC on the host-only net (e.g. `eth0`) |
| `ATTACKER_IP` / `TARGET_IP` / `GATEWAY_IP` | the three lab hosts (prompted if empty) |
| `LAB_NET` | CIDR the safety guard enforces |
| `HOME_NET` | Suricata's protected network |
| `SCOPE_FILE` | explicit attack allowlist (default `scope.txt`) |
| `ASSUME_YES` | `1` skips the interactive "type YES" gate (CI/scripted) |
| `SSH_PORT` / `SSH_USER` | SSH brute-force target details |
| `SURICATA_EVE` | path to `eve.json` consumed by `make dashboard` |
| `SNAPLEN` | `0` = full packets |
| `WARMUP_SECS` | settle time before firing attacks |
| `ALLOW_NONLAB` | keep `0`; overrides the RFC1918 guard only if you insist |

---

## Requirements

Core (Kali or any Debian): `nmap hydra tcpdump tshark arpspoof iproute2 python3
suricata`. Install Suricata via `make suricata-install`.

The **GUI** needs nothing beyond `python3` (stdlib only — no pip install). It
binds to `127.0.0.1:8000` by default and refuses to bind elsewhere unless
`GUI_ALLOW_REMOTE=1`. IDS actions inside the GUI (start/stop, reading logs) need
root — run `sudo make gui` for those, everything else works unprivileged.

Extra tracks pull extra tools, and every script degrades gracefully when one is
missing: `metasploit-framework` (exploit), `exploitdb`/searchsploit (suggest),
`whatweb nikto gobuster ffuf sqlmap` (web). For HTML→PDF reports install one of
`pandoc`+LaTeX, `weasyprint`, or `wkhtmltopdf` (HTML alone needs nothing extra).

---

## Verification

What CI checks on every push (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

| Job | Checks |
|-----|--------|
| **Lint** | `bash -n` on every script + `shellcheck --severity=error` |
| **Tests** | `bats tests/*.bats` — **65/65 pass** (guards, scope gate, config, analysis, rules, reporting, new SMB/FTP modules, GUI server API) |
| **Suricata rules** | `local.rules` compiles in a live Suricata container (20/20 loaded) |
| **Docker target** | the vulnerable target image builds and serves its decoys |

Reproduce locally:

```bash
make test        # bats suite
make lint        # bash -n + shellcheck
```

## License / ethics

For **authorized, isolated lab use only**. The guard deliberately blocks public
targets; do not remove it to test systems you do not own.

- [LICENSE](LICENSE) — MIT, with an ethics notice
- [SECURITY.md](SECURITY.md) — scope policy and the built-in protections
- [CONTRIBUTING.md](CONTRIBUTING.md) — how to add rules, modules and tests
