# =============================================================================
#  security-lab :: Dockerized attacker (optional)
#  A Kali container with the tooling the framework needs. Heavy (~2 GB).
#  It is only started via the "full" compose profile; the isolated target is
#  enough to reproduce the framework end-to-end from your host.
# =============================================================================
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nmap hydra tcpdump tshark dsniff \
      suricata jq python3 pandoc curl ca-certificates \
      net-tools iproute2 bash make git \
 && apt-get -y full-upgrade \
 && rm -rf /var/lib/apt/lists/*

# The framework is bind-mounted at run time (see docker-compose.yml), so the
# container always runs your current working tree.
WORKDIR /opt/security-lab

CMD ["/bin/bash", "-lc", "make help; echo; echo 'Attacker container ready. The framework is at /opt/security-lab.'; exec bash"]
