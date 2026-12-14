# =============================================================================
#  security-lab :: Dockerized vulnerable target
#  DELIBERATELY INSECURE — lab use only, on an isolated network.
#  Mirrors the parts of Metasploitable2 this framework exercises:
#    * SSH with weak throwaway credentials (msfadmin:msfadmin, root:toor)
#    * a banner service on :80 you can fingerprint with nmap -sV
#    * a fake FTP and Telnet listener so the recon/detection rules have targets
# =============================================================================
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server \
      python3 \
      iproute2 \
      net-tools \
      procps \
      curl \
      bash \
 && rm -rf /var/lib/apt/lists/*

# --- weak accounts (the whole point of the exercise) -------------------------
RUN useradd -m -s /bin/bash msfadmin \
 && echo 'msfadmin:msfadmin' | chpasswd \
 && echo 'root:toor'         | chpasswd

# --- allow password auth (and root) for the lab only -------------------------
RUN sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/'              /etc/ssh/sshd_config \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && sed -i 's/^#\?UsePAM.*/UsePAM no/'                                /etc/ssh/sshd_config \
 && ssh-keygen -A

# --- services -----------------------------------------------------------------
COPY banner.py   /usr/local/bin/banner.py
COPY decoys.py   /usr/local/bin/decoys.py
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/banner.py /usr/local/bin/decoys.py /usr/local/bin/entrypoint.sh

EXPOSE 21 22 23 80

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
