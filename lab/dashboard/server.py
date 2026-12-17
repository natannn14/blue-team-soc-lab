#!/usr/bin/env python3
"""Live dashboard for the SOC lab: one button, one fixed attack, real Wazuh alerts."""
import json
import os
import shlex
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ATTACK = shlex.split(os.environ.get("SOCLAB_ATTACK", "sudo -n /usr/local/sbin/soclab-attack"))
FIREWALL = shlex.split(os.environ.get("SOCLAB_FIREWALL", "sudo -n /usr/local/sbin/soclab-firewall"))
ALERTS = Path(os.environ.get("SOCLAB_ALERTS", "/var/ossec/logs/alerts/alerts.json"))
BIND = os.environ.get("SOCLAB_BIND", "0.0.0.0")
PORT = int(os.environ.get("SOCLAB_PORT", "8080"))
COOLDOWN = int(os.environ.get("SOCLAB_COOLDOWN", "310"))  # > the rule's 300s window
ATTACKER_IP = "172.30.0.66"
PAGE = Path(__file__).with_name("index.html").read_bytes()

lock = threading.Lock()
state = {"running": False, "attempts": [], "alert": None, "blocked": False,
         "firewall_ok": False, "events": [], "error": None}
ready_at = 0.0


def event(kind, text):
    with lock:
        state["events"].append({"t": time.strftime("%H:%M:%S"), "kind": kind, "text": text})


def watch_firewall():
    while True:
        try:
            r = subprocess.run(FIREWALL, capture_output=True, text=True, timeout=15)
            ok = r.returncode == 0
            blocked = ok and ATTACKER_IP in r.stdout
        except (OSError, subprocess.SubprocessError):
            ok = blocked = False
        with lock:
            was = state["blocked"]
            state["firewall_ok"] = ok
            if ok:
                state["blocked"] = blocked
        if ok and blocked != was:
            if blocked:
                # alerts.json can lag the firewall by a second; keep the timeline causal
                for _ in range(20):
                    with lock:
                        if state["alert"] or not state["running"]:
                            break
                    time.sleep(0.5)
                event("block", f"Active Response: DROP {ATTACKER_IP} on the target firewall")
            else:
                event("unblock", f"Block expired: {ATTACKER_IP} removed from the firewall")
        time.sleep(1.5)


def watch_alerts():
    f, inode = None, None
    while True:
        try:
            st = ALERTS.stat()
            if f is None or st.st_ino != inode or st.st_size < f.tell():
                first = f is None and inode is None
                if f:
                    f.close()
                f = ALERTS.open("rb")
                inode = os.fstat(f.fileno()).st_ino
                if first:
                    f.seek(0, os.SEEK_END)
            while True:
                pos = f.tell()
                line = f.readline()
                if not line.endswith(b"\n"):
                    f.seek(pos)
                    break
                try:
                    a = json.loads(line)
                except ValueError:
                    continue
                rule = a.get("rule", {})
                if rule.get("id") == "100002" and a.get("data", {}).get("srcip") == ATTACKER_IP:
                    alert = {"id": rule["id"], "level": rule.get("level"),
                             "description": rule.get("description"),
                             "mitre": ", ".join(rule.get("mitre", {}).get("id", [])),
                             "srcip": ATTACKER_IP}
                    with lock:
                        state["alert"] = alert
                    event("alert", f"Wazuh rule 100002 fired (level {alert['level']})")
        except OSError:
            pass
        time.sleep(0.5)


def run_attack():
    global ready_at
    event("info", "Attack started: 10 SSH logins with wrong passwords")
    error = None
    try:
        p = subprocess.Popen(ATTACK, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in p.stdout:
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1] in ("denied", "blocked", "error"):
                with lock:
                    state["attempts"].append(parts[1])
            else:
                print("attack:", line.rstrip(), flush=True)
        if p.wait() != 0:
            error = f"attack process exited with code {p.returncode}"
    except OSError as e:
        error = f"could not start the attack: {e.strerror}"
    with lock:
        state["running"] = False
        state["error"] = error
        ready_at = time.time() + COOLDOWN
    event("error" if error else "info", error or "Attack finished")


def start():
    with lock:
        if state["running"] or state["blocked"] or time.time() < ready_at or not state["firewall_ok"]:
            return False
        state.update(running=True, attempts=[], alert=None, events=[], error=None)
    threading.Thread(target=run_attack, daemon=True).start()
    return True


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def send(self, code, body, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.send(200, PAGE, "text/html; charset=utf-8")
        elif self.path == "/api/state":
            with lock:
                body = json.dumps({**state, "cooldown": max(0, int(ready_at - time.time()))}).encode()
            self.send(200, body)
        else:
            self.send(404, b"{}")

    def do_POST(self):
        if self.path != "/api/attack" or self.headers.get("X-SOC-Lab") != "1":
            self.send(404, b"{}")
        elif start():
            self.send(202, b"{}")
        else:
            self.send(409, b"{}")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=watch_firewall, daemon=True).start()
    threading.Thread(target=watch_alerts, daemon=True).start()
    print(f"SOC lab dashboard on http://{BIND}:{PORT}", flush=True)
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
