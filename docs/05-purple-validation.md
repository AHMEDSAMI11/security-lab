# 05 · Purple-team validation loop

This is what turns an *exercise* into a *demonstration of detection coverage*: for
every attack, we do not just run it — we prove the sensor caught it.

## One command

```bash
make validate            # all three techniques
make validate T=recon    # just the port scan
make validate T=brute    # just SSH brute force
make validate T=arpspoof # just ARP spoof
```

## What it does

```
for each technique:
  1. snapshot the current length of fast.log        (baseline line count)
  2. run the attack (nmap -sS | hydra | arpspoof)
  3. tail fast.log from the baseline line onward
  4. look for the technique's expected detection:
       - recon/brute  -> the Suricata SID in fast.log
       - arpspoof     -> scripts/detect-arp.sh sees a poisoned ARP cache
  5. PASS (detected) or FAIL (missed)
write reports/validation-<ts>.txt
```

The line-count baseline is deliberate: it means an old alert from a previous run
can never be mistaken for a fresh detection.

ARP is verified out-of-band because Suricata 7.x/8.x cannot load `alert arp`
rules; the ARP step runs `scripts/detect-arp.sh` in the background while
`arpspoof` fires and passes when the detector observes the cache being poisoned.

## Interpreting results

```
PASS  port-scan                    sid:1000001   hits:3
PASS  ssh-bruteforce               sid:1000002   hits:9
PASS  arp-spoof                    arp-detector
---------------------------------------
pass=3  fail=0
```

- **PASS** → sensor engineering is working for that technique.
- **FAIL** → either Suricata isn't running, `local.rules` isn't loaded, the
  threshold wasn't reached, or the traffic never hit the monitored interface
  (e.g. the attack was bridged around the sensor).

## Common FAIL causes & fixes

| Symptom | Cause | Fix |
|---------|-------|-----|
| all FAIL | Suricata not running | `make detect-start`; `pgrep -x suricata` |
| all FAIL | `local.rules` not in yaml | add to `rule-files:` and restart |
| scan FAIL only | rate too low | lower SID 1000001 count, or raise `--min-rate` |
| brute FAIL only | hydra too slow | lower SID 1000002 count / raise `-t` |
| arp FAIL only | no gateway / spoof never left the NIC | check `GATEWAY_IP`; run `make detect-arp SECS=20` |

## From detection to report

`make report` folds the latest `validation-*.txt` into a coverage table:

| Technique | ATT&CK | Detected |
|-----------|--------|----------|
| port-scan | | yes |
| ssh-bruteforce | | yes |
| arp-spoof | | yes |

## Extend it

Add a new row to the kill chain by:

1. writing a rule in `suricata/local.rules` with a fresh SID,
2. adding a `run_<technique>()` function in `scripts/06-purple-validate.sh`,
3. referencing the SID in `check_detected`.

That keeps the offensive tooling, the detection rule, and the proof harness in
lock-step — the essence of purple teaming.
