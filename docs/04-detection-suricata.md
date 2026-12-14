# 04 · Detection with Suricata

## Install & deploy

```bash
make suricata-install     # installs, pulls ET rules, deploys local.rules, tests
make detect-start         # run on the lab interface (-D daemonised)
make detect-logs          # tail /var/log/suricata/fast.log
```

Manual, step by step:

```bash
sudo apt update && sudo apt install -y suricata
sudo suricata -T -c /etc/suricata/suricata.yaml -v      # validate config
sudo suricata-update                                     # refresh rules
sudo systemctl restart suricata
```

Confirm `local.rules` is loaded — `suricata.yaml` must list it under
`rule-files:`:

```yaml
rule-files:
  - suricata.rules
  - local.rules
```

## The rule sets

- **`emerging-scan`** — port scan / reconnaissance signatures.
- **`emerging-attack_response`** — exploit & intrusion responses.

Enable/refresh them with `sudo suricata-update`. Our custom rules live in
`suricata/local.rules` and are the ones the purple loop checks by SID.

## Custom detections (this lab)

| SID | Detects | Threshold | ATT&CK |
|-----|---------|-----------|--------|
| 1000001 | nmap SYN sweep | 20 SYN / 5s / src | T1595.001 |
| 1000002 | SSH brute force | 8 conn / 10s / src | T1110.001 |
| 1000003 | ARP spoof | 5 gratuitous ARP / 5s | T1557.002 |
| 1000004 | ICMP sweep | 10 echo / 5s | T1018 |
| 1000005 | FIN scan | 5 / 5s | T1595.002 |
| 1000006 | XMAS scan | 5 / 5s | T1595.002 |
| 1000007 | aggressive scan | 200 SYN / 5s | T1595.001 |
| 1000008 | SSH spray | 15 est / 20s | T1110.003 |
| 1000009 | Telnet use | per-conn | T1021.004 |
| 1000010 | SMB access | per-conn | T1021.002 |
| 1000011 | reverse shell (nc -e) | per-conn | T1059.004 |
| 1000012 | Meterpreter marker | per-conn | T1055 |
| 1000013 | sqlmap user-agent | per-conn | T1190 |
| 1000014 | Nikto user-agent | per-conn | T1595.002 |
| 1000015 | webshell `?cmd=` | per-conn | T1505.003 |
| 1000016 | DNS tunneling (long label) | per-conn | T1071.004 |
| 1000017 | SSH on a non-standard port | per-conn | T1572 |
| 1000018 | large ICMP payload | dsize>512 | T1048.003 |
| 1000019 | large outbound transfer | 500 pkts / 30s | T1041 |
| 1000020 | SMB exploit attempt | SMBv1 header | T1210 |

> **About SID 1000003 (ARP).** Suricata 7.x/8.x reject `alert arp` at load time,
> so this rule is **not** in `local.rules` — it ships separately as
> `suricata/local-arp.rules` and `install-suricata.sh` deploys it only on builds
> that accept it. On modern builds, ARP spoofing is detected by
> `scripts/detect-arp.sh` (independent of the IDS), which is what
> `make validate` and `make detect-arp` use.

## Why `threshold: type both`

`both` = needs *count* hits within *seconds* **and** then rate-limits, so you get
an alert on the burst without one line per packet flooding `fast.log`.

## Too many alerts? Tune.

```bash
sudo suricata-update list-sources        # available feeds
sudo suricata-update enable-source <name>
sudo suricata-update && sudo systemctl restart suricata
```

For a quiet lab, set the threshold counts as low as in `local.rules`; for a busy
one, raise them based on the baseline in `analysis/`.

## Verify the ruleset compiles

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -v
```

A clean run prints `Configuration provided was successfully loaded`.

## Where alerts live

- `fast.log` — one line per alert (human readable), used by `make validate`.
- `eve.json` — full JSON (use for SIEM ingestion / Kibana / Splunk).
- `stats.log` — performance counters.
