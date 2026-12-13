# Security Lab — Engagement Report

| Field | Value |
|-------|-------|
| Date | |
| Tester | |
| Attacker | 192.168.56.102 (Kali) |
| Target | 192.168.56.101 (Metasploitable2) |
| Network | 192.168.56.0/24 (host-only, isolated) |
| Authorization | Lab-owned VMs only; no external scope |

## 1. Executive summary
_2–3 sentences: what was tested, what was found, overall risk._

## 2. Scope & methodology
- Isolation verified: no default route, no internet from lab.
- Phases: reconnaissance → credential attack → MITM → detection validation.

## 3. Findings

### 3.1 Weak SSH credentials  — Severity: High
- **Evidence:** `logs/hydra-*.log`, pcap SHA256 `________`.
- **ATT&CK:** T1110.001.
- **Impact:** unauthenticated remote shell.
- **Fix:** disable password auth, use keys, fail2ban, strong unique creds.

### 3.2 ARP spoofing / MITM  — Severity: Medium (L2 trust)
- **Evidence:** `captures/mitm-*.pcap`, filter `arp`.
- **ATT&CK:** T1557.002.
- **Impact:** traffic interception on the local segment.
- **Fix:** Dynamic ARP Inspection, port security, static ARP for critical hosts.

### 3.3 Information disclosure via services — Severity: varies
- **Evidence:** `logs/nmap-*/scan.txt`, `vuln.txt`.

## 4. Evidence index

| Artifact | Path | SHA256 |
|----------|------|--------|
| packet capture | captures/cap.pcap | |
| analysis | analysis/cap.pcap.analysis.txt | |
| scan | logs/nmap-*/scan.txt | |
| brute log | logs/hydra-*.log | |
| detection | reports/validation-*.txt | |

## 5. Detection coverage (purple loop)

| Technique | ATT&CK | SID | Detected |
|-----------|--------|-----|----------|
| port scan | T1595.001 | 1000001 | |
| ssh brute | T1110.001 | 1000002 | |
| arp spoof | T1557.002 | 1000003 | |

## 6. Recommendations (prioritised)
1. Rotate the compromised credential.
2. Harden SSH (keys-only, fail2ban).
3. Enable DAI / port security.
4. Tune IDS thresholds to the environment baseline.

## 7. Appendix — Wireshark filters used
```
tcp.port == 22
arp
icmp
ssh.auth.username
```
