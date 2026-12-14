# Contributing

Thanks for wanting to improve `security-lab`. This project is deliberately
small and shell-first: every script sources `scripts/lib.sh` and reads its
defaults from `lab.conf`.

## Ground rules

- **Keep it safe.** No change may weaken the guard in `scripts/lib.sh`
  (`require_lab_target`) or the `scope.txt` enforcement. New offensive scripts
  must call the same helpers (`resolve_target`, `enforce_scope`,
  `confirm_action`) before doing anything.
- **No hard-coded IPs.** Values resolve **prompt → environment → `lab.conf`**.
- **Degrade gracefully.** Tool tracks (Metasploit, web scanners, reporting)
  must no-op with a clear message when a binary is missing.
- **Stay shell-portable.** `#!/usr/bin/env bash`; do not assume zsh.

## Before you open a PR

```bash
make lint    # bash -n + shellcheck (errors only)
make test    # bats suite — keep it green (currently 46/46)
```

CI runs the same, plus compiling `suricata/local.rules` in a live Suricata
container and a Docker target smoke test.

## Adding a detection rule

1. Add the rule to `suricata/local.rules` using the next free SID in the
   **1000001–1000099** lab range.
2. Tag it with `metadata: mitre_technique_id ...` and a valid `classtype`.
3. Confirm it compiles: `suricata -T -c /etc/suricata/suricata.yaml -S suricata/local.rules`.
   (`alert arp` rules are rejected by Suricata 7/8 — those live in
   `suricata/local-arp.rules` and are handled out-of-band by
   `scripts/detect-arp.sh`.)
4. If the rule proves a kill-chain step, wire the step into
   `scripts/06-purple-validate.sh` so `make validate` covers it.

## Adding an exploit module

Drop a Metasploit resource script in `exploits/` using the `__RHOSTS__` /
`__LHOST__` placeholders; `scripts/08-exploit.sh` substitutes them. Then add the
name to the module table in that script so `make exploit NAME=list` shows it.
