# Security & scope policy

`security-lab` is an **offensive-security tool**. That makes its scope rules part
of the product, not an afterthought.

## Authorized use only

This framework exists to be run against a lab you own or are explicitly
authorized to test — ideally an isolated host-only network such as
`192.168.56.0/24` (VirtualBox/KVM host-only) or the bundled Docker bridge.

**Do not** remove or bypass the guard to point it at systems you do not own or
lack written permission to test. Doing so may be illegal in your jurisdiction.

## Built-in protections

Every offensive script refuses to act until **all** of these pass:

1. **RFC1918 guard** — the target must be inside `LAB_NET` and must be a private
   address. This is hard-coded in `scripts/lib.sh` (`require_lab_target`).
2. **Scope allowlist** — the target must appear in `scope.txt`. Mismatches are
   refused before a packet is sent.
3. **Typed confirmation** — the operator must type `YES`
   (skip only with `ASSUME_YES=1` for scripted/CI runs).

`ALLOW_NONLAB=1` exists for unusual topologies, but overriding the guard is an
explicit, deliberate act.

### The web GUI (`make gui`)

The GUI is a front-end over the same scripts, so every rule above still applies.
On top of that it:

- binds to **127.0.0.1 only** and refuses other addresses without
  `GUI_ALLOW_REMOTE=1`;
- requires the same **typed YES** in the browser before any attack module runs
  (the server rejects runs without `confirm: "YES"`, then sets `ASSUME_YES=1`
  for that subprocess only);
- whitelists module parameters and only serves files from the generated
  artifact directories.

It is still an attack launcher — do not tunnel it, port-forward it or expose it
beyond your own machine.

## Lab isolation checklist

- [ ] The target is a **host-only / internal** network, not bridged to a
      production LAN or the internet.
- [ ] `TARGET_IP` in `lab.conf` (or the prompt) points at **your** lab host.
- [ ] `scope.txt` lists only that host/CIDR.
- [ ] You own the hardware/VMs and the network in between.

## Reporting a problem in this tool

Found a bug in the framework itself (a guard that can be bypassed, a broken
detection, a script that leaks to the wrong interface)? Open an issue describing
the impact and the smallest reproduction. **Do not** include live credentials or
third-party real-world target details.

## No warranty

Provided **as is**, without warranty. You are responsible for how you use it.
