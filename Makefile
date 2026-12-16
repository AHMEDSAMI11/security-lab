# =============================================================================
#  security-lab :: Makefile  —  one command per phase of the kill-chain
#  Run `make help` to list targets. Everything sources lab.conf.
# =============================================================================
SHELL := /bin/bash
S := scripts

.PHONY: help setup preflight recon brute arpspoof capture analyze \
        exploit suggest web smb-enum ftp-enum detect-arp \
        suricata-install detect-start detect-stop detect-logs validate report report-html dashboard run clean \
        gui test lint

help: ## show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-18s\033[0m %s\n",$$1,$$2}'

test: ## run the bats suite (tests/*.bats)
	@if command -v bats >/dev/null 2>&1; then bats --print-output-on-failure tests/*.bats; \
	else echo "bats not installed — see tests/README or 'apt install bats'"; exit 1; fi

lint: ## bash -n + shellcheck on every script
	@fail=0; for f in scripts/*.sh suricata/*.sh docker/target/*.sh; do bash -n "$$f" || fail=1; done; \
	 if command -v shellcheck >/dev/null 2>&1; then \
	   shellcheck --severity=error --exclude=SC1091,SC1090 scripts/*.sh suricata/*.sh || fail=1; \
	 else echo "shellcheck not installed (skipped)"; fi; \
	 [ "$$fail" -eq 0 ] && echo "lint OK"

setup: ## interactive wizard — prompts for the target IP (and the rest)
	@bash $(S)/setup.sh

preflight: ## verify the lab is wired correctly (prompts for IP if unset)
	@bash $(S)/00-preflight.sh

recon: ## host discovery + port/service/OS/vuln scan
	@bash $(S)/01-recon.sh

brute: ## SSH credential brute force
	@bash $(S)/02-brute.sh

arpspoof: ## ARP spoof MITM (default 30s, optional: make arpspoof DUR=60 SNIFF=1)
	@bash $(S)/03-arpspoof.sh $(or $(DUR),30) $(or $(SNIFF),0)

capture: ## start/stop capture: make capture ACT=start|stop|run [SECS=20]
	@bash $(S)/04-capture.sh $(or $(ACT),run) $(or $(SECS),20)

analyze: ## analyze newest pcap (or PCAP=captures/x.pcap)
	@bash $(S)/05-analyze-pcap.sh $(PCAP)

suricata-install: ## install Suricata + ET rules + custom local.rules
	@bash suricata/install-suricata.sh

detect-start: ## run Suricata on the lab interface
	@ifc=$$(bash -c 'source $(S)/lib.sh; resolve_iface >/dev/null 2>&1; printf "%s" "$$LAB_IFACE"'); \
	if [ -z "$$ifc" ]; then echo "no interface known — run: make setup"; exit 1; fi; \
	echo "starting Suricata on $$ifc"; \
	sudo suricata -i "$$ifc" -c $${SURICATA_CONF:-/etc/suricata/suricata.yaml} -D

detect-stop: ## stop Suricata
	@sudo pkill -x suricata || true

detect-logs: ## tail the fast.log alert stream
	@sudo tail -f /var/log/suricata/fast.log

validate: ## PURPLE LOOP: run attack(s), confirm Suricata detected them
	@bash $(S)/06-purple-validate.sh $(or $(T),all)

exploit: ## Metasploit RCE: make exploit NAME=list | NAME=vsftpd_234_backdoor
	@bash $(S)/08-exploit.sh $(or $(NAME),list)

suggest: ## Exploit-DB suggestions from the last nmap scan (searchsploit)
	@bash $(S)/09-suggest.sh

web: ## Web app testing: whatweb/nikto/gobuster/ffuf (+ SQLMAP_URL for sqlmap)
	@bash $(S)/10-web.sh

smb-enum: ## SMB/Samba enumeration: NetBIOS, anonymous shares, enum4linux, NSE
	@bash $(S)/13-smb-enum.sh

ftp-enum: ## FTP enumeration: ftp-anon/syst/bounce NSE (add BRUTE=1 for hydra)
	@bash $(S)/14-ftp-enum.sh

detect-arp: ## ARP-spoofing detector (Suricata can't load alert arp): SECS=15
	@bash $(S)/detect-arp.sh $(or $(SECS),15)

report: ## build the Markdown report from logs/ + analysis/
	@bash $(S)/07-report.sh

report-html: ## convert the Markdown report to HTML (and PDF if an engine exists)
	@bash $(S)/12-report-html.sh $(MD)

dashboard: ## eve.json -> standalone HTML dashboard + ATT&CK coverage
	@bash $(S)/11-dashboard.sh $(EVE)

run: ## full kill-chain demo: recon -> brute -> arpspoof -> analyze -> validate -> report
	@bash $(S)/run-all.sh

gui: ## zero-dependency web GUI (control room): make gui [PORT=8000 HOST=127.0.0.1]
	@python3 gui/serve.py --port "$(or $(PORT),8000)" --host "$(or $(HOST),127.0.0.1)"

clean: ## remove generated captures/analysis/reports (asks first)
	@read -p "delete captures/ analysis/ logs/ reports/? [y/N] " a; \
	 case $$a in y|Y) rm -rf captures/* analysis/* logs/* reports/*; echo cleaned;; *) echo aborted;; esac
