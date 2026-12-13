# 01 · Lab setup

Goal: two VMs — **Kali (attacker)** and **Metasploitable2 (target)** — on an
isolated **host-only** network `192.168.56.0/24`, with no route to the internet
or the production LAN.

## 1. Virtualization network (VMware Workstation / Player)

1. *Edit → Virtual Network Editor*.
2. Select **VMnet1 (Host-only)**, set subnet `192.168.56.0`, mask
   `255.255.255.0`, and **uncheck** "Use local DHCP" (we assign static IPs).
3. Make sure the adapter has **no** NAT/bridge and DNS is not forwarded — the
   host-only network must not reach outside.

VirtualBox equivalent: *File → Host Network Manager*, create a host-only
adapter with the same subnet and disable DHCP.

## 2. Attach each VM

| VM | Adapter type | IP |
|----|--------------|----|
| Kali | Host-only (VMnet1) | 192.168.56.102 |
| Metasploitable2 | Host-only (VMnet1) | 192.168.56.101 |

> Metasploitable ships on `192.168.56.101` by default when on VMnet1.

## 3. Configure Kali

```bash
sudo ip addr add 192.168.56.102/24 dev eth0      # if not already
sudo ip link set eth0 up
ip -br a | grep 192.168.56
```

If you prefer persistence, add to `/etc/network/interfaces` or use
`nmcli con mod`. Confirm you are **not** on the internet:

```bash
ip route        # should only show 192.168.56.0/24, no default via internet
```

## 4. Connectivity check

```bash
ping -c 3 192.168.56.101
arp -n 192.168.56.101
```

Expect the Metasploitable host to answer. If not, the VMs are on different
VMnet adapters or the firewall is blocking (Metasploitable has none by default).

## 5. Wire it into this framework

No IP is baked in. Run the wizard and answer the prompts (interface and
attacker IP are auto-detected and offered as defaults):

```bash
make setup
```

It asks for the **target IP**, derives the lab CIDR from it, and writes your
answers to `lab.conf`. Prefer to skip the wizard? Every script prompts for the
target the first time it needs it, or you can override per-command:

```bash
TARGET_IP=192.168.56.101 make recon
```

Then:

```bash
make preflight
```

### Side note — this sandbox

If you are running these scripts *inside* this Kali container, note that its only
real NIC here is `eth0 = 192.168.133.129/24` (a NAT range). There is **no**
`192.168.56.x` interface, so `make preflight` will correctly fail until the lab
VMs are actually attached. The scripts are written to run inside your real lab.
