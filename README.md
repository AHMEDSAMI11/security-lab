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
| No safety rails | Safety guard blocks non-lab / public targets |
| Manual Wireshark filtering | `make analyze` auto-produces a protocol/conv/SSH report |
| Hand-typed Suricata rule | 10 MITRE-tagged rules covering the whole chain |
| "Did it work?" by eyeballing | `make validate` runs the attack **and** confirms the SID fired |
| Ad-hoc notes | `make report` emits a Markdown report with hashes + ATT&CK table |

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
│   ├── 06-purple-validate.sh# attack → confirm Suricata SID fired
│   ├── 07-report.sh         # build Markdown report
│   └── run-all.sh           # the whole chain, end to end
├── suricata/
│   ├── local.rules          # custom detections (MITRE tagged)
│   └── install-suricata.sh  # install + deploy + config test
├── docs/                    # deep-dive playbooks (see below)
├── captures/  analysis/  reports/  logs/   # generated
└── wordlists/pass.txt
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
make capture ACT=start  # tcpdump up
make brute              # hydra
make arpspoof DUR=30 SNIFF=1
make capture ACT=stop
make analyze            # pcap → evidence

# 5. purple loop: attack AND confirm detection
make validate T=all

# 6. report
make report
```

Everything in one shot: `make run`.

---

## The kill chain → detection map

| Step | Script | Suricata SID | ATT&CK |
|------|--------|--------------|--------|
| SYN sweep | `01-recon.sh` | 1000001 / 1000007 | T1595.001 |
| FIN/XMAS scan | `01-recon.sh` | 1000005 / 1000006 | T1595.002 |
| ICMP discovery | `01-recon.sh` | 1000004 | T1018 |
| SSH brute | `02-brute.sh` | 1000002 / 1000008 | T1110.001/.003 |
| ARP spoof | `03-arpspoof.sh` | 1000003 | T1557.002 |
| Telnet usage | any | 1000009 | T1021.004 |
| SMB access | any | 1000010 | T1021.002 |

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
| `ATTACKER_IP` / `TARGET_IP` / `GATEWAY_IP` | the three lab hosts |
| `LAB_NET` | CIDR the safety guard enforces |
| `HOME_NET` | Suricata's protected network |
| `SNAPLEN` | `0` = full packets |
| `WARMUP_SECS` | settle time before firing attacks |

---

## Requirements

Kali (or any Debian) with: `nmap hydra tcpdump tshark arpspoof iproute2 iptables
suricata`. Install Suricata via `make suricata-install`.

## License / ethics

For **authorized, isolated lab use only**. The guard deliberately blocks public
targets; do not remove it to test systems you do not own.
