# security-lab

**Repo:** https://github.com/AHMEDSAMI11/security-lab

A self-contained **offensive + defensive lab framework** for a Kali ⇄ Metasploitable
pair on an isolated host-only network. It runs a realistic kill chain
(recon → brute force → ARP-spoof MITM), captures the traffic, auto-analyses the
pcap, and then **proves that Suricata detected every step** (purple-team loop).

> **Scope & safety.** Everything is driven by `lab.conf` and gated by a
> hard-coded guard in `scripts/lib.sh` that refuses any target outside
> `LAB_NET` and any non-RFC1918 address. Attacks stay on the lab wire.

---

## Why this is more than the original exercise

| Original exercise | This framework |
|---|---|
| Copy-pasted one-off commands | One config file drives every script |
| No safety rails | RFC1918 guard **plus** a `scope.txt` allowlist + typed YES gate |
| Manual Wireshark filtering | `make analyze` auto-produces a protocol/conv/SSH report |
| Hand-typed Suricata rule | 19 MITRE-tagged rules + an out-of-band ARP detector |
| "Did it work?" by eyeballing | `make validate` runs the attack **and** confirms the detection fired |
| Ad-hoc notes | `make report` / `make report-html` / `make dashboard` emit evidence |
| Manual exploit hunting | `make suggest` (searchsploit) + `make exploit` (Metasploit modules) |
| Nothing for web apps | `make web` (whatweb/nikto/gobuster/ffuf/sqlmap) |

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
│   ├── detect-arp.sh        # out-of-band ARP-spoof detector
│   └── run-all.sh           # the whole chain, end to end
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

# 6. purple loop: attack AND confirm detection
make validate T=all
make detect-arp SECS=15  # standalone ARP-spoof check (Suricata can't alert on ARP)

# 7. report + dashboard
make report              # Markdown
make report-html         # HTML (and PDF where an engine is installed)
make dashboard           # eve.json → HTML dashboard + ATT&CK coverage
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
| Tunneling / exfiltration | any | sid 1000016–1000019 | T1071.004 / T1572 / T1048 / T1041 |

> **Why ARP is special.** Suricata 7.x/8.x reject `alert arp` at load time
> (ARP is not an app-layer protocol), so `local.rules` never contains it.
> `scripts/detect-arp.sh` watches ARP independently and is what the purple loop
> checks for the MITM step. The rule still ships as `suricata/local-arp.rules`
> and is auto-deployed by `install-suricata.sh` only on builds that accept it.

See `docs/` for the full narrative and `docs/05-purple-validation.md` for how the
detection-proof loop works.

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

Extra tracks pull extra tools, and every script degrades gracefully when one is
missing: `metasploit-framework` (exploit), `exploitdb`/searchsploit (suggest),
`whatweb nikto gobuster ffuf sqlmap` (web). For HTML→PDF reports install one of
`pandoc`+LaTeX, `weasyprint`, or `wkhtmltopdf` (HTML alone needs nothing extra).

## License / ethics

For **authorized, isolated lab use only**. The guard deliberately blocks public
targets; do not remove it to test systems you do not own.
