#!/usr/bin/env python3
# =============================================================================
#  security-lab :: GUI server — a zero-dependency web control room.
#
#  Runs every existing `make` phase behind a browser dashboard with a live
#  terminal (SSE streaming), a lab.conf/scope.txt editor, a Suricata detection
#  center and a log/capture/report file viewer. Python stdlib only — nothing
#  to pip install.
#
#  Safety model (unchanged, on purpose):
#    * the shell scripts' guard (RFC1918 + LAB_NET + scope.txt) still runs for
#      every attack — the GUI cannot bypass lib.sh;
#    * attack modules require a typed YES in the browser; the server then runs
#      the script with ASSUME_YES=1 so the GUI confirmation replaces the tty
#      prompt (same gate, new surface);
#    * the server binds to 127.0.0.1 by default. Remote binding needs
#      GUI_ALLOW_REMOTE=1 and is NOT recommended — this thing launches attacks.
# =============================================================================
import argparse
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GUI_DIR = Path(__file__).resolve().parent
STATIC_DIR = GUI_DIR / "static"
LOGS_DIR = PROJECT_ROOT / "logs"
CAPTURES_DIR = PROJECT_ROOT / "captures"
ANALYSIS_DIR = PROJECT_ROOT / "analysis"
REPORTS_DIR = PROJECT_ROOT / "reports"

MAX_FILE_BYTES = 512 * 1024          # per-file read cap for the viewer
MAX_BODY_BYTES = 64 * 1024           # POST cap
SSE_MAX_SECONDS = 2 * 3600
TERMINAL_SNAPSHOT = 600              # lines replayed on stream attach

CONF_KEYS = {
    "LAB_IFACE", "ATTACKER_IP", "TARGET_IP", "GATEWAY_IP", "LAB_NET", "HOME_NET",
    "SSH_PORT", "SSH_USER", "WORDLIST_SRC", "CAPTURE_PORT", "PCAP_NAME", "SNAPLEN",
    "SURICATA_CONF", "SURICATA_FASTLOG", "SURICATA_EVE", "SURICATA_LOCAL_RULES",
    "SURICATA_RULE_SRC", "SCOPE_FILE", "ASSUME_YES", "WARMUP_SECS", "ALLOW_NONLAB",
}
IP_KEYS = {"TARGET_IP", "ATTACKER_IP", "GATEWAY_IP"}
CIDR_KEYS = {"LAB_NET", "HOME_NET"}
INT_KEYS = {"SSH_PORT", "CAPTURE_PORT", "SNAPLEN", "WARMUP_SECS"}
BOOL_KEYS = {"ASSUME_YES", "ALLOW_NONLAB"}
PATH_KEYS = {"WORDLIST_SRC", "SCOPE_FILE", "SURICATA_CONF", "SURICATA_FASTLOG",
             "SURICATA_EVE", "SURICATA_LOCAL_RULES", "SURICATA_RULE_SRC"}


# The GUI mirrors lib.sh's guard for display ONLY — lib.sh stays authoritative.
def ip_in_cidr(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def is_rfc1918(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in RFC1918_NETS)


def guard_verdict(target: str, lab_net: str, allow_nonlab: str) -> dict:
    v = {"target": target, "lab_net": lab_net, "allow_nonlab": allow_nonlab == "1",
         "in_net": False, "is_private": False, "ok": False, "reason": ""}
    if not target:
        v["reason"] = "TARGET_IP is empty — set it in the Config tab (or make setup)"
        return v
    if v["allow_nonlab"]:
        v["ok"] = True
        v["reason"] = "ALLOW_NONLAB=1 — the guard is disabled (not recommended)"
        return v
    if not lab_net:
        v["reason"] = "LAB_NET is empty — it is derived from the target at run time"
        return v
    v["in_net"] = ip_in_cidr(target, lab_net)
    v["is_private"] = is_rfc1918(target)
    if not v["in_net"]:
        v["reason"] = f"{target} is NOT inside LAB_NET={lab_net} — scripts will refuse"
    elif not v["is_private"]:
        v["reason"] = f"{target} is a public address — scripts will refuse (lab only)"
    else:
        v["ok"] = True
        v["reason"] = f"{target} is inside LAB_NET={lab_net} and RFC1918 private — OK"
    return v


# --- configuration (lab.conf / scope.txt) ------------------------------------
CONF_LINE = re.compile(r'^([A-Z_]+)="\$\{([A-Z_]+):-(.*)\}"\s*$')


def read_lab_conf() -> dict:
    values = {}
    for line in (PROJECT_ROOT / "lab.conf").read_text(encoding="utf-8").splitlines():
        m = CONF_LINE.match(line)
        if m and m.group(1) == m.group(2) and m.group(1) in CONF_KEYS:
            values[m.group(1)] = m.group(3)
    return values


def validate_conf_value(key: str, value: str) -> str:
    """Return an error string, or '' when the value is acceptable."""
    if key not in CONF_KEYS:
        return f"unknown key: {key}"
    if "\n" in value or '"' in value or "$" in value or "`" in value or "\\" in value:
        return f"{key}: quotes/newlines/$ are not allowed"
    if value == "":
        return ""  # empty means "auto-detect / prompt" for most keys
    if key in IP_KEYS:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return f"{key}: not a valid IPv4 address"
    elif key in CIDR_KEYS:
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            return f"{key}: not a valid CIDR (e.g. 192.168.133.0/24)"
    elif key in INT_KEYS:
        if not value.isdigit():
            return f"{key}: must be a number"
    elif key in BOOL_KEYS:
        if value not in ("0", "1"):
            return f"{key}: must be 0 or 1"
    elif key in PATH_KEYS:
        if value.startswith("/") and key in ("WORDLIST_SRC", "SCOPE_FILE", "SURICATA_RULE_SRC"):
            return f"{key}: this one is relative to the project root"
        if ".." in Path(value).parts:
            return f"{key}: '..' is not allowed"
    return ""


def write_lab_conf(new_values: dict) -> dict:
    """Merge validated values into lab.conf, preserving comments/order."""
    errors = {k: e for k, e in
              ((k, validate_conf_value(k, str(v))) for k, v in new_values.items())
              if e}
    if errors:
        return {"ok": False, "errors": errors}

    path = PROJECT_ROOT / "lab.conf"
    lines = path.read_text(encoding="utf-8").splitlines()
    seen = set()
    out = []
    for line in lines:
        m = CONF_LINE.match(line)
        if m and m.group(1) == m.group(2) and m.group(1) in new_values:
            key = m.group(1)
            out.append(f'{key}="${{{key}:-{new_values[key]}}}"')
            seen.add(key)
        else:
            out.append(line)
    missing = [k for k in new_values if k not in seen]
    if missing:
        out.append("")
        out.append("# added by the GUI")
        for k in missing:
            out.append(f'{k}="${{{k}:-{new_values[k]}}}"')

    tmp = path.with_name("lab.conf.tmp")
    tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return {"ok": True, "errors": {}}


def scope_path(conf: dict) -> Path:
    raw = conf.get("SCOPE_FILE") or "scope.txt"
    p = Path(raw)
    return p if p.is_absolute() else PROJECT_ROOT / p


def read_scope(conf: dict) -> dict:
    p = scope_path(conf)
    text = p.read_text(encoding="utf-8") if p.is_file() else ""
    entries = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            entries.append(line)
    return {"path": str(p), "exists": p.is_file(), "text": text, "entries": entries}


def write_scope(conf: dict, text: str) -> dict:
    if "\x00" in text or len(text) > 65536:
        return {"ok": False, "error": "scope content rejected"}
    p = scope_path(conf)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, p)
    return {"ok": True}


# --- environment discovery ----------------------------------------------------
def detect_iface_ip() -> tuple:
    iface, ip = "", ""
    if shutil.which("ip"):
        try:
            out = subprocess.run(["ip", "-o", "-4", "addr", "show", "scope", "global"],
                                 capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and not re.match(r"^(lo|docker|veth|br-|virbr|tun|tap)", parts[1]):
                    iface, ip = parts[1], parts[3].split("/")[0]
                    break
        except Exception:
            pass
    return iface, ip


def tool_list() -> dict:
    core = ["nmap", "hydra", "tcpdump", "tshark", "arpspoof", "suricata", "ip",
            "smbclient", "nmblookup", "enum4linux", "enum4linux-ng",
            "msfconsole", "searchsploit",
            "whatweb", "nikto", "gobuster", "ffuf", "sqlmap"]
    return {t: bool(shutil.which(t)) for t in core}


def suricata_pids() -> list:
    if not shutil.which("pgrep"):
        return []
    try:
        out = subprocess.run(["pgrep", "-x", "suricata"],
                             capture_output=True, text=True, timeout=5).stdout
        return [l for l in out.split() if l.strip()]
    except Exception:
        return []


def read_tail(path: str, n: int = 120) -> dict:
    p = Path(path)
    if not p.is_file():
        return {"exists": False, "readable": False, "lines": []}
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        return {"exists": True, "readable": True, "lines": lines[-n:]}
    except OSError as e:
        return {"exists": True, "readable": False, "lines": [],
                "error": f"{getattr(e, 'strerror', e)} — run the GUI as root to read IDS logs"}


def eve_alert_summary(path: str, tail_bytes: int = 2_000_000, top: int = 100) -> dict:
    """Aggregate eve.json alerts: per (sid) count + signature + last seen."""
    p = Path(path)
    if not p.is_file():
        return {"exists": False, "readable": False, "alerts": []}
    try:
        with p.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - tail_bytes))
            blob = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError as e:
        return {"exists": True, "readable": False, "alerts": [],
                "error": f"{getattr(e, 'strerror', e)} — run the GUI as root to read IDS logs"}
    agg, order = {}, []
    for line in blob:
        if '"alert"' not in line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        al = ev.get("alert")
        if not al:
            continue
        sid = str(al.get("signature_id"))
        if sid not in agg:
            agg[sid] = {"sid": sid, "signature": al.get("signature", ""),
                        "count": 0, "action": al.get("action", ""),
                        "last": ev.get("timestamp", "")}
            order.append(sid)
        agg[sid]["count"] += 1
        last = ev.get("timestamp")
        if last:
            agg[sid]["last"] = last
    ordered = sorted(agg.values(), key=lambda a: a["count"], reverse=True)[:top]
    return {"exists": True, "readable": True, "alerts": ordered}


# --- module catalog -----------------------------------------------------------
def _p(key, label, default="", ptype="text", options=None, help=""):
    return {"key": key, "label": label, "default": default,
            "type": ptype, "options": options or [], "help": help}


def module_catalog() -> list:
    m = []
    add = m.append
    add({"id": "preflight", "make": "preflight", "name": "Preflight", "phase": "Setup",
         "kind": "info", "desc": "Verify wiring before anything: interface, IPs, reachability, tooling.",
         "params": [], "cli": "make preflight"})
    add({"id": "suricata-install", "make": "suricata-install", "name": "Install Suricata",
         "phase": "Setup", "kind": "ids",
         "desc": "Install Suricata + ET rules + deploy local.rules (needs sudo).",
         "params": [], "cli": "make suricata-install"})
    add({"id": "recon", "make": "recon", "name": "Recon & port scan", "phase": "Attack",
         "kind": "attack", "gate": "reconnaissance / port scanning",
         "desc": "Host discovery + nmap SYN/version/OS scan + vuln script pass.",
         "expects": "sid 1000001 / 1000004", "params": [], "cli": "make recon"})
    add({"id": "smb-enum", "make": "smb-enum", "name": "SMB enumeration", "phase": "Attack",
         "kind": "attack", "gate": "SMB/Samba enumeration",
         "desc": "NetBIOS names, anonymous shares, share probing, enum4linux, SMB NSE.",
         "expects": "sid 1000010 / 1000020", "params": [], "cli": "make smb-enum"})
    add({"id": "ftp-enum", "make": "ftp-enum", "name": "FTP enumeration", "phase": "Attack",
         "kind": "attack", "gate": "FTP enumeration (brute when BRUTE=1)",
         "desc": "ftp-anon/syst/bounce NSE pass; optional hydra FTP brute (sid 1000021).",
         "expects": "sid 1000021 (BRUTE=1)",
         "params": [_p("BRUTE", "Add hydra FTP brute stage", "0", "toggle"),
                    _p("FTP_PORT", "FTP port", "21", "number")],
         "cli": "make ftp-enum   # BRUTE=1 make ftp-enum"})
    add({"id": "brute", "make": "brute", "name": "SSH brute force", "phase": "Attack",
         "kind": "attack", "gate": "SSH credential brute force",
         "desc": "hydra against ssh://target with wordlists/pass.txt.",
         "expects": "sid 1000002 / 1000008",
         "params": [_p("SSH_USER", "SSH user (empty = lab.conf)", "", "text")],
         "cli": "make brute"})
    add({"id": "arpspoof", "make": "arpspoof", "name": "ARP spoof (MITM)", "phase": "Attack",
         "kind": "attack", "gate": "ARP-spoof man-in-the-middle",
         "desc": "Poison target-gateway ARP tables, optional tcpdump, auto ARP restore.",
         "expects": "scripts/detect-arp.sh + sid 1000003 where supported",
         "params": [_p("DUR", "Duration (seconds)", "30", "number"),
                    _p("SNIFF", "Capture while spoofing", "0", "toggle")],
         "cli": "make arpspoof DUR=30"})
    add({"id": "web", "make": "web", "name": "Web testing", "phase": "Attack",
         "kind": "attack", "gate": "web application testing",
         "desc": "whatweb fingerprint, nikto, gobuster/ffuf dir-bust, optional sqlmap.",
         "expects": "sid 1000013 / 1000014 / 1000015",
         "params": [_p("SQLMAP_URL", "sqlmap target URL (optional)", "", "text")],
         "cli": "make web"})
    add({"id": "exploit", "make": "exploit", "name": "Metasploit module", "phase": "Attack",
         "kind": "attack", "gate": "Metasploit exploitation",
         "desc": "Run an exploits/*.rc resource script (vsftpd, Samba, IRC, distcc...).",
         "expects": "sid 1000011 / 1000012",
         "params": [_p("NAME", "Module", "list", "select",
                       options=["list"] + sorted(p.stem for p in (PROJECT_ROOT / "exploits").glob("*.rc")))],
         "cli": "make exploit NAME=list"})
    add({"id": "capture", "make": "capture", "name": "tcpdump capture", "phase": "Purple loop",
         "kind": "info",
         "desc": "Start / stop / timed tcpdump around an attack.",
         "params": [_p("ACT", "Action", "run", "select", options=["start", "stop", "run"]),
                    _p("SECS", "Seconds (for run)", "20", "number")],
         "cli": "make capture ACT=start"})
    add({"id": "analyze", "make": "analyze", "name": "Analyze pcap", "phase": "Purple loop",
         "kind": "info", "desc": "tshark protocol/conversation/SSH analysis of the newest capture.",
         "params": [_p("PCAP", "pcap path (optional)", "", "text")], "cli": "make analyze"})
    add({"id": "suggest", "make": "suggest", "name": "Exploit suggestions", "phase": "Purple loop",
         "kind": "info", "desc": "searchsploit matches against the last nmap scan.",
         "params": [], "cli": "make suggest"})
    add({"id": "validate", "make": "validate", "name": "Purple validation", "phase": "Purple loop",
         "kind": "attack", "gate": "purple-team detection validation (runs live attacks)",
         "desc": "Run an attack, then PROVE Suricata detected it (fast.log sid check).",
         "expects": "sid 1000001 / 1000002 / ARP detector",
         "params": [_p("T", "Technique", "all", "select",
                       options=["all", "recon", "brute", "arpspoof"])],
         "cli": "make validate T=all"})
    add({"id": "detect-arp", "make": "detect-arp", "name": "ARP detector", "phase": "Purple loop",
         "kind": "purple", "desc": "Out-of-band ARP-spoof detector (Suricata can't load alert arp).",
         "params": [_p("SECS", "Watch seconds", "15", "number")],
         "cli": "make detect-arp SECS=15"})
    add({"id": "detect-start", "make": "detect-start", "name": "Start Suricata", "phase": "IDS",
         "kind": "ids", "desc": "Run Suricata on the lab interface (needs sudo).",
         "params": [], "cli": "make detect-start"})
    add({"id": "detect-stop", "make": "detect-stop", "name": "Stop Suricata", "phase": "IDS",
         "kind": "ids", "desc": "Stop the Suricata daemon (needs sudo).",
         "params": [], "cli": "make detect-stop"})
    add({"id": "report", "make": "report", "name": "Markdown report", "phase": "Reporting",
         "kind": "report", "desc": "Build the evidence report from logs/ + analysis/.",
         "params": [], "cli": "make report"})
    add({"id": "report-html", "make": "report-html", "name": "HTML report", "phase": "Reporting",
         "kind": "report", "desc": "Render the Markdown report to HTML (PDF if an engine exists).",
         "params": [], "cli": "make report-html"})
    add({"id": "dashboard", "make": "dashboard", "name": "Suricata dashboard", "phase": "Reporting",
         "kind": "report", "desc": "eve.json to standalone HTML dashboard + ATT&CK coverage.",
         "params": [], "cli": "make dashboard"})
    add({"id": "run", "make": "run", "name": "Full kill chain", "phase": "Reporting",
         "kind": "attack", "gate": "FULL kill-chain run (recon, brute force, ARP-spoof MITM)",
         "desc": "run-all.sh: recon, brute, arpspoof, analyze, validate, report.",
         "params": [], "cli": "make run"})
    return m


# --- job manager ---------------------------------------------------------------
class Job:
    def __init__(self, module_id: str, label: str, argv: list, env: dict):
        self.id = uuid.uuid4().hex[:12]
        self.module = module_id
        self.label = label
        self.argv = argv
        self.env = env
        self.lines = []
        self.status = "running"
        self.exit = None
        self.aborted = False
        self.started = time.time()
        self.ended = None
        self.proc = None
        self.cond = threading.Condition()
        ts = time.strftime("%Y%m%d-%H%M%S")
        self.log_path = LOGS_DIR / f"gui-{module_id}-{ts}-{self.id[:4]}.log"

    def start(self):
        LOGS_DIR.mkdir(exist_ok=True)
        self._logf = self.log_path.open("w", encoding="utf-8")
        self.proc = subprocess.Popen(
            self.argv, cwd=str(PROJECT_ROOT), env=self.env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, start_new_session=True,
        )
        self.t = threading.Thread(target=self._pump, daemon=True)
        self.t.start()

    def _pump(self):
        assert self.proc and self.proc.stdout
        for raw in self.proc.stdout:
            line = raw.rstrip("\r\n")
            self._logf.write(line + "\n")
            self._logf.flush()
            with self.cond:
                self.lines.append(line)
                self.cond.notify_all()
        self.proc.wait()
        self._logf.close()
        self.ended = time.time()
        self.exit = self.proc.returncode
        self.status = ("aborted" if self.aborted else
                       "done" if self.exit == 0 else "failed")
        with self.cond:
            self.cond.notify_all()

    def stop(self):
        if self.proc and self.status == "running":
            self.aborted = True
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except Exception:
                try:
                    self.proc.terminate()
                except Exception:
                    pass

    def snapshot(self, n=TERMINAL_SNAPSHOT):
        with self.cond:
            return self.lines[-n:], self.status, self.exit


class JobManager:
    def __init__(self):
        self.job = None
        self.lock = threading.Lock()

    def active(self):
        with self.lock:
            return self.job

    def start(self, module, params, confirmed) -> dict:
        with self.lock:
            if self.job and self.job.status == "running":
                return {"ok": False,
                        "error": f"a job is already running: {self.job.label} (stop it first)"}
        kind = module.get("kind")
        is_attack = kind == "attack"
        if is_attack and confirmed != "YES":
            return {"ok": False,
                    "error": "attack modules require the typed YES authorization in the browser"}

        argv = ["make", "-C", str(PROJECT_ROOT), module["make"]]
        env = os.environ.copy()
        env.setdefault("TERM", "dumb")
        env["NO_COLOR"] = "1"
        clean_params = {}
        for p in module.get("params", []):
            raw = str(params.get(p["key"], p["default"]) if params else p["default"])
            raw = raw.strip()
            if not raw:
                continue
            if p["type"] == "toggle":
                raw = "1" if raw in ("1", "true", "on", "yes") else "0"
            if p["type"] == "number" and not raw.isdigit():
                return {"ok": False, "error": f"parameter {p['key']} must be a number"}
            if not re.fullmatch(r"[A-Za-z0-9_./:@&=?+%-]{0,200}", raw):
                return {"ok": False, "error": f"parameter {p['key']} has characters I refuse to pass"}
            clean_params[p["key"]] = raw
            env[p["key"]] = raw
            argv.append(f"{p['key']}={raw}")

        # The browser YES gate replaces the tty gate — set it for this run only.
        if is_attack:
            env["ASSUME_YES"] = "1"

        job = Job(module["id"], module["name"], argv, env)
        job.start()
        with self.lock:
            self.job = job
        return {"ok": True, "job": self.summary(job)}

    def stop(self) -> dict:
        with self.lock:
            job = self.job
        if not job or job.status != "running":
            return {"ok": False, "error": "no running job"}
        job.stop()
        return {"ok": True}

    @staticmethod
    def summary(job):
        return {"id": job.id, "module": job.module, "label": job.label,
                "status": job.status, "exit": job.exit,
                "started": job.started, "ended": job.ended,
                "lines": len(job.lines), "log": str(job.log_path)}


JOBS = JobManager()


# --- HTTP handler -----------------------------------------------------------------
FILE_ROOTS = [LOGS_DIR, CAPTURES_DIR, ANALYSIS_DIR, REPORTS_DIR]


class Handler(BaseHTTPRequestHandler):
    server_version = "security-lab-gui/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if args and "/api/stream" in str(args[0]):
            return
        sys.stderr.write("[gui] %s\n" % (fmt % args))

    # -- plumbing ------------------------------------------------------------------
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY_BYTES:
            raise ValueError("body too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def _guard_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")

    # -- GET -----------------------------------------------------------------------
    def do_GET(self):
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)
        try:
            if path == "/":
                return self._static_file("index.html", "text/html; charset=utf-8")
            if path.startswith("/static/"):
                return self._static(unquote(path[len("/static/"):]))
            if path == "/api/state":
                return self._api_state()
            if path == "/api/modules":
                return self._json({"modules": module_catalog()})
            if path == "/api/stream":
                return self._api_stream()
            if path == "/api/files":
                return self._api_files(qs)
            if path == "/api/file":
                return self._api_file(qs)
            if path == "/api/detect":
                return self._api_detect()
            return self._json({"error": "not found"}, 404)
        except BrokenPipeError:
            pass
        except Exception as e:                    # never kill the server on one request
            try:
                self._json({"error": f"{type(e).__name__}: {e}"}, 500)
            except Exception:
                pass

    def _static(self, name):
        table = {"style.css": "text/css; charset=utf-8",
                 "app.js": "application/javascript; charset=utf-8"}
        if name not in table:
            return self._json({"error": "not found"}, 404)
        return self._static_file(name, table[name])

    def _static_file(self, name, ctype):
        p = (STATIC_DIR / name).resolve()
        if not str(p).startswith(str(STATIC_DIR)) or not p.is_file():
            return self._json({"error": "not found"}, 404)
        body = p.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._guard_headers()
        self.end_headers()
        self.wfile.write(body)

    def _api_state(self):
        conf = read_lab_conf()
        iface, ip = detect_iface_ip()
        target = conf.get("TARGET_IP", "")
        net = conf.get("LAB_NET", "")
        scope = read_scope(conf)
        job = JOBS.active()
        tools = tool_list()
        gw = ""
        if shutil.which("ip"):
            try:
                gw = subprocess.run(["ip", "route", "show", "default"],
                                    capture_output=True, text=True, timeout=5).stdout.split()[2]
            except Exception:
                gw = ""
        return self._json({
            "project": PROJECT_ROOT.name,
            "config": conf,
            "resolved": {"iface": conf.get("LAB_IFACE") or iface, "attacker_ip": ip,
                         "gateway": gw},
            "guard": guard_verdict(target, net, conf.get("ALLOW_NONLAB", "0")),
            "scope": {"entries": scope["entries"], "exists": scope["exists"],
                      "text": scope["text"]},
            "tools": tools,
            "missing_core": [t for t in ("nmap", "hydra", "tcpdump", "tshark", "arpspoof")
                             if not tools.get(t)],
            "suricata_running": bool(suricata_pids()),
            "job": JOBS.summary(job) if job else None,
        })

    def _api_files(self, qs):
        which = (qs.get("dir") or ["logs"])[0]
        sub = unquote((qs.get("path") or [""])[0]).strip("/")
        base = {"logs": LOGS_DIR, "captures": CAPTURES_DIR,
                "analysis": ANALYSIS_DIR, "reports": REPORTS_DIR}.get(which)
        if base is None:
            return self._json({"error": "unknown dir"}, 400)
        cur = (base / sub).resolve()
        if not str(cur).startswith(str(base)) or not cur.is_dir():
            return self._json({"error": "bad path"}, 400)
        items = []
        try:
            for entry in sorted(cur.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower())):
                st = entry.stat()
                items.append({"name": entry.name, "dir": entry.is_dir(),
                              "size": st.st_size, "mtime": int(st.st_mtime),
                              "rel": f"{sub}/{entry.name}".strip("/")})
        except OSError as e:
            return self._json({"error": str(e)}, 500)
        return self._json({"dir": which, "path": sub, "items": items})

    def _api_file(self, qs):
        rel = unquote((qs.get("path") or [""])[0]).strip("/")
        which = rel.split("/", 1)[0] if "/" in rel else ""
        base = {"logs": LOGS_DIR, "captures": CAPTURES_DIR,
                "analysis": ANALYSIS_DIR, "reports": REPORTS_DIR}.get(which)
        candidates = []
        if base is not None:
            candidates.append(base / rel[len(which) + 1:])
        conf = read_lab_conf()
        for key in ("SURICATA_FASTLOG", "SURICATA_EVE"):
            if qs.get("kind") == [key]:
                candidates.append(Path(conf.get(key, "")))
        p = None
        for c in candidates:
            try:
                c = c.resolve()
            except OSError:
                continue
            inside = any(str(c).startswith(str(r)) for r in FILE_ROOTS)
            ids_log = str(c) in (str(Path(conf.get("SURICATA_FASTLOG", "")).resolve()),
                                 str(Path(conf.get("SURICATA_EVE", "")).resolve()))
            if (inside or ids_log) and c.is_file():
                p = c
                break
        if p is None:
            return self._json({"error": "file not allowed or not found"}, 403)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            return self._json({"error": getattr(e, "strerror", str(e))}, 403)
        truncated = len(text.encode()) > MAX_FILE_BYTES
        if truncated:
            text = text.encode()[:MAX_FILE_BYTES].decode("utf-8", errors="ignore")
        return self._json({"path": str(p), "content": text, "truncated": truncated})

    def _api_detect(self):
        conf = read_lab_conf()
        fast = conf.get("SURICATA_FASTLOG", "/var/log/suricata/fast.log")
        eve = conf.get("SURICATA_EVE", "/var/log/suricata/eve.json")
        return self._json({
            "running": bool(suricata_pids()),
            "pids": suricata_pids(),
            "fastlog": {"path": fast, **read_tail(fast)},
            "eve": eve_alert_summary(eve),
        })

    # -- SSE -----------------------------------------------------------------------
    def _api_stream(self):
        job = JOBS.active()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        def send(event, data):
            payload = "event: %s\ndata: %s\n\n" % (event, json.dumps(data))
            self.wfile.write(payload.encode())
            self.wfile.flush()

        try:
            if job is None:
                send("idle", {"message": "no job yet — run a module from the Dashboard"})
                return
            lines, status, exitc = job.snapshot()
            send("meta", JOBS.summary(job))
            for ln in lines:
                send("line", ln)
            idx = len(job.lines)
            deadline = time.time() + SSE_MAX_SECONDS
            while time.time() < deadline:
                new = None
                with job.cond:
                    # Re-read live status every iteration — the job may finish
                    # while we are parked in cond.wait().
                    if job.status != "running":
                        status, exitc = job.status, job.exit
                        break
                    if len(job.lines) > idx:
                        new = job.lines[idx:]
                        idx = len(job.lines)
                    else:
                        job.cond.wait(timeout=2.0)
                        continue
                for ln in new:
                    send("line", ln)
            send("exit", {"status": status, "exit": exitc,
                          "lines": len(job.lines), "log": str(job.log_path)})
        except (BrokenPipeError, ConnectionResetError):
            pass

    # -- POST ----------------------------------------------------------------------
    def do_POST(self):
        u = urlparse(self.path)
        try:
            body = self._body()
            if u.path == "/api/run":
                return self._api_run(body)
            if u.path == "/api/stop":
                return self._json(JOBS.stop())
            if u.path == "/api/config":
                return self._api_config(body)
            if u.path == "/api/guard":
                return self._json(guard_verdict(
                    body.get("target", ""), body.get("net", ""),
                    body.get("allow_nonlab", "0")))
            return self._json({"error": "not found"}, 404)
        except (json.JSONDecodeError, ValueError):
            return self._json({"error": "bad request body"}, 400)
        except Exception as e:
            try:
                self._json({"error": f"{type(e).__name__}: {e}"}, 500)
            except Exception:
                pass

    def _api_run(self, body):
        mid = body.get("module", "")
        module = next((m for m in module_catalog() if m["id"] == mid), None)
        if module is None:
            return self._json({"ok": False, "error": f"unknown module: {mid}"}, 400)
        return self._json(JOBS.start(module, body.get("params") or {},
                                     body.get("confirm", "")))

    def _api_config(self, body):
        which = body.get("file")
        if which == "lab.conf":
            values = body.get("values") or {}
            if not isinstance(values, dict):
                return self._json({"ok": False, "error": "values must be an object"}, 400)
            res = write_lab_conf({str(k): str(v) for k, v in values.items()})
            return self._json(res, 200 if res["ok"] else 400)
        if which == "scope.txt":
            res = write_scope(read_lab_conf(), body.get("content", ""))
            return self._json(res, 200 if res["ok"] else 400)
        return self._json({"ok": False, "error": "unknown file"}, 400)


# --- main -----------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="security-lab GUI (stdlib only)")
    ap.add_argument("--host", default=os.environ.get("GUI_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("GUI_PORT", "8000")))
    args = ap.parse_args()

    if args.host not in ("127.0.0.1", "localhost") \
            and os.environ.get("GUI_ALLOW_REMOTE", "0") != "1":
        sys.exit("refusing to bind a non-loopback address without GUI_ALLOW_REMOTE=1\n"
                 "(this GUI launches attacks — keep it on your own machine)")

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.daemon_threads = True
    print(f"""
  security-lab :: control room
  http://{args.host}:{args.port}/

  project : {PROJECT_ROOT}
  binds   : {args.host} (loopback by default — this UI launches attacks)

  safety  : scripts/lib.sh guard + scope.txt still gate every attack.
            Attack modules ask for a typed YES in the browser.
  sudo    : IDS actions (detect-start/stop, reading IDS logs) need root —
            run the GUI from a root shell or use passwordless sudo.
""", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye", flush=True)


if __name__ == "__main__":
    main()
