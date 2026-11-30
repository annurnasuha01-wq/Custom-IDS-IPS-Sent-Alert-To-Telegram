#!/usr/bin/env python3
"""
Custom IDS/IPS with real-time Telegram alerting
================================================
Detects SSH, web-login and RDP brute-force activity and notifies
administrators through a Telegram bot.

    SSH  -> follows /var/log/auth.log             (failed password lines)
    Web  -> follows /var/log/apache2/access.log   (POST /login.php)
    RDP  -> live capture with tshark              (TCP SYNs to port 3389)

Configuration comes from environment variables or a local .env file
(see .env.example and docs/GETTING_STARTED.md).

Usage:
    sudo python3 ids_telegram.py          # start monitoring
    sudo python3 ids_telegram.py --test   # send a test message to Telegram

Use only on your own lab or systems you are authorised to protect.
"""

import ipaddress
import os
import re
import socket
import subprocess
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

try:
    import requests
except ImportError:
    sys.exit("Missing dependency. Run: sudo apt install python3-requests")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
def load_dotenv(path=".env"):
    """Minimal .env loader (KEY=VALUE per line). Real env vars take priority."""
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_dotenv()


def env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        sys.exit(f"Invalid value for {name}: it must be a whole number")


def env_set(name):
    return {x.strip() for x in os.environ.get(name, "").split(",") if x.strip()}


BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
CHAT_ID = os.environ.get("CHAT_ID", "")

SSH_LOG = os.environ.get("SSH_LOG", "/var/log/auth.log")
APACHE_LOG = os.environ.get("APACHE_LOG", "/var/log/apache2/access.log")
LOGIN_PATH = os.environ.get("LOGIN_PATH", "/login.php")
INTERFACE = os.environ.get("INTERFACE", "eth0")
RDP_PORT = env_int("RDP_PORT", 3389)

WINDOW = env_int("WINDOW_SECONDS", 60)          # sliding window length
SSH_THRESHOLD = env_int("SSH_THRESHOLD", 5)     # failed logins per window
WEB_THRESHOLD = env_int("WEB_THRESHOLD", 5)     # login POSTs per window
RDP_THRESHOLD = env_int("RDP_THRESHOLD", 20)    # SYN packets per window
ALERT_COOLDOWN = env_int("ALERT_COOLDOWN", 60)  # seconds between alerts per IP

WHITELIST = env_set("WHITELIST")                # IPs that are never flagged
AUTO_BLOCK = os.environ.get("AUTO_BLOCK", "0") == "1"
DEBUG = os.environ.get("DEBUG", "0") == "1"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def log(level, msg):
    print(f"{datetime.now():%H:%M:%S} [{level}] {msg}", flush=True)


def local_ips():
    ips = {"127.0.0.1", "::1"}
    try:
        out = subprocess.run(
            ["hostname", "-I"], capture_output=True, text=True, timeout=5
        ).stdout
        ips.update(out.split())
    except (OSError, subprocess.SubprocessError):
        pass
    return ips


OWN_IPS = local_ips()


def send_telegram(text):
    """Send a message through the Telegram Bot API. Never raises."""
    if not (BOT_TOKEN and CHAT_ID):
        return False
    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
            data={"chat_id": CHAT_ID, "text": text},
            timeout=10,
        )
        if not resp.ok:
            log("WARN", f"Telegram API returned HTTP {resp.status_code}")
        return resp.ok
    except requests.RequestException as exc:
        # Only the exception type is logged: the message may contain the token.
        log("WARN", f"Could not reach Telegram ({type(exc).__name__})")
        return False


class SlidingWindow:
    """Counts events per key inside the last `window` seconds (thread-safe)."""

    def __init__(self, window):
        self.window = window
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def add(self, key):
        now = time.time()
        with self.lock:
            q = self.hits[key]
            q.append(now)
            while q and now - q[0] > self.window:
                q.popleft()
            return len(q)


_state_lock = threading.Lock()
_last_alert = {}
_blocked = set()


def cooldown_ok(kind, ip):
    """True if enough time passed since the last alert for this (kind, ip)."""
    now = time.time()
    with _state_lock:
        if now - _last_alert.get((kind, ip), 0) < ALERT_COOLDOWN:
            return False
        _last_alert[(kind, ip)] = now
        return True


def block_ip(ip):
    """Optional prevention: drop traffic from the offender with iptables."""
    if not AUTO_BLOCK:
        return ""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if addr.is_loopback or ip in OWN_IPS or ip in WHITELIST:
        return "Not blocked (own or whitelisted address)"
    with _state_lock:
        if ip in _blocked:
            return "Already blocked"
        _blocked.add(ip)
    try:
        subprocess.run(
            ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
            check=True, timeout=10,
        )
        return "Blocked with iptables"
    except (OSError, subprocess.SubprocessError):
        with _state_lock:
            _blocked.discard(ip)
        return "Block FAILED (is iptables installed and are you root?)"


def raise_alert(kind, ip, detail):
    if ip in WHITELIST or not cooldown_ok(kind, ip):
        return
    action = block_ip(ip)
    log("ALERT", f"{kind} Brute Force Detected from {ip} | {detail}")
    lines = [
        f"🚨 [IDS] {kind} Brute Force Detected",
        f"Source IP : {ip}",
        f"Details   : {detail}",
        f"Host      : {socket.gethostname()}",
        f"Time      : {datetime.now():%Y-%m-%d %H:%M:%S}",
    ]
    if action:
        lines.append(f"Action    : {action}")
    send_telegram("\n".join(lines))


def follow(path):
    """Yield new lines appended to `path` (like `tail -F`)."""
    warned = False
    while not os.path.exists(path):
        if not warned:
            log("WARN", f"Waiting for {path} to appear ...")
            warned = True
        time.sleep(5)
    fh = open(path, "r", errors="replace")
    fh.seek(0, os.SEEK_END)
    inode = os.fstat(fh.fileno()).st_ino
    while True:
        line = fh.readline()
        if line:
            yield line
            continue
        time.sleep(0.5)
        try:  # log rotation: reopen when the file is replaced
            if os.stat(path).st_ino != inode:
                fh.close()
                fh = open(path, "r", errors="replace")
                inode = os.fstat(fh.fileno()).st_ino
        except FileNotFoundError:
            pass


# ---------------------------------------------------------------------------
# Monitors
# ---------------------------------------------------------------------------
SSH_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)

WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "POST (?P<path>' + re.escape(LOGIN_PATH) + r'\S*) '
    r'[^"]*" (?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"'
)


def monitor_ssh():
    log("INFO", f"Monitoring SSH brute force ({SSH_LOG})")
    window = SlidingWindow(WINDOW)
    for line in follow(SSH_LOG):
        m = SSH_RE.search(line)
        if not m or m["ip"] in WHITELIST:
            continue
        count = window.add(m["ip"])
        if DEBUG:
            log("DEBUG", f"SSH failure from {m['ip']} ({count}/{SSH_THRESHOLD})")
        if count >= SSH_THRESHOLD:
            raise_alert(
                "SSH", m["ip"],
                f"{count} failed logins in {WINDOW}s (last user tried: {m['user']})",
            )


def monitor_web():
    log("INFO", f"Monitoring web login brute force ({APACHE_LOG}, POST {LOGIN_PATH})")
    window = SlidingWindow(WINDOW)
    for line in follow(APACHE_LOG):
        m = WEB_RE.search(line)
        if not m or m["ip"] in WHITELIST:
            continue
        count = window.add(m["ip"])
        if DEBUG:
            log("DEBUG", f"Login POST from {m['ip']} ({count}/{WEB_THRESHOLD})")
        if count >= WEB_THRESHOLD:
            detail = f"{count} POST {m['path']} in {WINDOW}s | UA: {m['ua']}"
            if "hydra" in m["ua"].lower():
                detail += " | Hydra user-agent detected"
            raise_alert("Web Login", m["ip"], detail)


def monitor_rdp():
    log("INFO", f"Monitoring RDP brute force (tshark on {INTERFACE}, port {RDP_PORT})")
    window = SlidingWindow(WINDOW)
    cmd = [
        "tshark", "-i", INTERFACE, "-l", "-n",
        "-f", f"tcp dst port {RDP_PORT}",
        "-Y", "tcp.flags.syn == 1 && tcp.flags.ack == 0",
        "-T", "fields", "-e", "ip.src",
    ]
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
        )
    except FileNotFoundError:
        log("ERROR", "tshark not found. Install it: sudo apt install tshark")
        return

    notes = deque(maxlen=5)
    for raw in proc.stdout:
        text = raw.strip()
        try:
            ipaddress.ip_address(text)
        except ValueError:
            if text:
                notes.append(text)  # tshark status or error lines
            continue
        if text in WHITELIST:
            continue
        count = window.add(text)
        if DEBUG:
            log("DEBUG", f"RDP SYN from {text} ({count}/{RDP_THRESHOLD})")
        if count >= RDP_THRESHOLD:
            raise_alert("RDP", text, f"{count} connection attempts (SYN) in {WINDOW}s")

    log("ERROR", "tshark exited. Last output: " + " | ".join(notes))
    log("ERROR", "Check INTERFACE (ip -br a) and run with sudo.")


def guarded(fn):
    """Run a monitor forever; restart it after an unexpected error."""
    def runner():
        while True:
            try:
                fn()
                return
            except Exception as exc:  # noqa: BLE001
                log("ERROR", f"{fn.__name__} crashed: {type(exc).__name__}: {exc}. Restarting in 5s")
                time.sleep(5)
    return runner


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main():
    if "--test" in sys.argv:
        if not (BOT_TOKEN and CHAT_ID):
            sys.exit("Set BOT_TOKEN and CHAT_ID first (see .env.example).")
        ok = send_telegram("✅ [IDS] Test message: Telegram alerting works.")
        sys.exit(0 if ok else "Test message failed. Check token, chat ID and internet.")

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        log("WARN", "Not running as root: log reading and packet capture will likely fail. Use sudo.")
    if not (BOT_TOKEN and CHAT_ID):
        log("WARN", "BOT_TOKEN / CHAT_ID not set: alerts will be shown in the console only.")
    if AUTO_BLOCK:
        log("WARN", "AUTO_BLOCK is ON: offenders will be dropped with iptables.")

    log("INFO", f"Window={WINDOW}s  SSH>={SSH_THRESHOLD}  Web>={WEB_THRESHOLD}  RDP>={RDP_THRESHOLD}")
    for target in (monitor_ssh, monitor_web, monitor_rdp):
        threading.Thread(target=guarded(target), daemon=True).start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log("INFO", "Stopped.")


if __name__ == "__main__":
    main()
