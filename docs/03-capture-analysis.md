# 03 · Capture & analysis

## Capture

```bash
make capture ACT=start                 # background tcpdump
# ... run attacks ...
make capture ACT=stop
# or a timed window:
make capture ACT=run SECS=60
```

The capture filter is `host <target> or host <gateway>` so the pcap stays
lab-scoped. Output: `captures/cap.pcap` (snaplen from `lab.conf`).

Manual equivalent:

```bash
sudo tcpdump -i eth0 -s 0 -w captures/cap.pcap 'host 192.168.56.101'
```

## The three required Wireshark filters

Open `captures/cap.pcap` in Wireshark and screenshot each:

| Filter | What it proves |
|--------|----------------|
| `tcp.port == 22` | the SSH brute-force handshake storm |
| `arp` | duplicate/gratuitous ARP = the poison |
| `icmp` | the discovery pings |

Tip: for `arp`, sort by *Info* and look for one MAC claiming two IPs — that is
the attacker (`192.168.56.102`'s MAC answering for `192.168.56.101`).

## Automated analysis instead of eyeballing

```bash
make analyze                          # newest pcap
make analyze PCAP=captures/cap.pcap  # specific file
```

`05-analyze-pcap.sh` uses `tshark` to emit `analysis/<pcap>.analysis.txt`
containing:

- file **SHA256** + size (chain-of-custody for the report),
- protocol hierarchy (`-z io,phs`),
- IPv4 conversations (`-z conv,ip`),
- the three required filters, pre-rendered,
- **SSH usernames attempted** (`ssh.message_code == 50` + `ssh.auth_username`)
  — this is the money shot: it names the accounts hydra tried.

## Recommended extra display filters for the screenshots

```
ssh                       # all SSH
ssh.auth.username         # names attempted
arp.duplicate-address-detected
icmp.type == 8
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

## Chain of custody

Every analysis includes the pcap hash. Paste that hash into the report
(`make report` does it for you) so the evidence is tamper-evident.
