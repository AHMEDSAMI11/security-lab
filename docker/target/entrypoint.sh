#!/usr/bin/env bash
# entrypoint.sh :: start the decoy services, the HTTP banner and finally sshd.
set -e

mkdir -p /run/sshd

python3 /usr/local/bin/decoys.py &
python3 /usr/local/bin/banner.py &

echo "[target] sshd is up on :22 (msfadmin:msfadmin, root:toor)"
exec /usr/sbin/sshd -D -e
