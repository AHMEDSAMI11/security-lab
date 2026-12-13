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
