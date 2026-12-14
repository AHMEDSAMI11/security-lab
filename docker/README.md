# Dockerized lab

Reproduce the whole framework **without a VM**. Two containers on an isolated
bridge (`172.30.0.0/24`):

| container | IP | what |
|-----------|----|------|
| `sl-target`  | 172.30.0.10 | deliberately-vulnerable Debian (weak SSH + decoy FTP/Telnet/HTTP) |
| `sl-attacker`| 172.30.0.2  | Kali with the full toolset (optional, `full` profile) |

Neither container can reach your real LAN.

## 1. Target only (fast)

```bash
cd docker
docker compose up -d --build          # builds & starts sl-target
docker compose ps
```

Then point the framework at it from your *host* Kali:

```bash
cd ..
make setup            # TARGET IP -> 172.30.0.10   (interface: docker0 / your bridge)
make preflight
make recon            # nmap finds :22 :21 :23 :80
make brute            # msfadmin:msfadmin falls out
```

## 2. Full stack (target + attacker container)

```bash
cd docker
docker compose --profile full up -d --build
docker compose exec attacker bash
# inside the container:
make setup            # TARGET IP -> 172.30.0.10
make preflight && make run
```

## Tear down

```bash
docker compose --profile full down
```

## Notes

- The target is **intentionally weak** (password auth, `msfadmin:msfadmin`,
  `root:toor`). Never expose it beyond the compose bridge.
- `172.30.0.0/24` is RFC1918, so the framework's safety guard accepts it while
  still refusing anything public.
- The attacker image is ~2 GB and only used with `--profile full`.
