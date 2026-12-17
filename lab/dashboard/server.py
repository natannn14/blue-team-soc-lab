#!/usr/bin/env python3
"""Live dashboard for the SOC lab: one button, one fixed attack, real Wazuh alerts."""
import json
import os
import re
import secrets
import shlex
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ATTACK = shlex.split(os.environ.get("SOCLAB_ATTACK", "sudo -n /usr/local/sbin/soclab-attack"))
FIREWALL = shlex.split(os.environ.get("SOCLAB_FIREWALL", "sudo -n /usr/local/sbin/soclab-firewall"))
AUTHLOG = shlex.split(os.environ.get("SOCLAB_AUTHLOG", "sudo -n /usr/local/sbin/soclab-authlog"))
ALERTS = shlex.split(os.environ.get("SOCLAB_ALERTS", "sudo -n /usr/local/sbin/soclab-alerts"))
BIND = os.environ.get("SOCLAB_BIND", "0.0.0.0")
PORT = int(os.environ.get("SOCLAB_PORT", "8080"))
COOLDOWN = int(os.environ.get("SOCLAB_COOLDOWN", "310"))  # > the rule's 300s window
ATTACKER_IP = "172.30.0.66"
PAGE = Path(__file__).with_name("index.html").read_bytes()

lock = threading.Lock()
state = {"running": False, "attempts": [], "alert": None, "blocked": False,
         "firewall_ok": False, "events": [], "error": None}
# Raw evidence for the current run. The visitor code is only shown to whoever typed it.
run = {"code": None, "token": None, "before": set(), "alerts_before": set(), "log": [], "alert_raw": None,
       "iptables": "", "iptables_blocked": ""}
ready_at = 0.0


def read_authlog():
    try:
        r = subprocess.run(AUTHLOG, capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.splitlines() if r.returncode == 0 else None


def watch_authlog():
    while True:
        with lock:
            code, before = run["code"], run["before"]
            active = code and (state["running"] or state["blocked"])
        if active:
            lines = read_authlog()
            if lines is not None:
                tag = re.compile(rf"\blab-{code}\b")
                mine = [l for l in lines if tag.search(l) and l not in before][-60:]
                with lock:
                    if run["code"] == code and len(mine) >= len(run["log"]):
                        run["log"] = mine
        time.sleep(1.5)


def snapshot(token):
    with lock:
        data = {**state, "cooldown": max(0, int(ready_at - time.time())),
                "raw": {"authlog": "\n".join(run["log"]),
                        "alert": json.dumps(run["alert_raw"], indent=2) if run["alert_raw"] else "",
                        "iptables": run["iptables"], "iptables_blocked": run["iptables_blocked"]}}
        code, owner = run["code"], run["token"]
        mine = bool(owner and token) and secrets.compare_digest(owner.encode(), token.encode("latin-1", "replace"))
        body = json.dumps({**data, "mine": mine, "code": code if mine else None})
    if code and not mine:
        body = body.replace(f"lab-{code}", "lab-******")
    return body.encode()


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
                run["iptables"] = r.stdout.strip()
                if blocked:
                    run["iptables_blocked"] = r.stdout.strip()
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


def find_alert(code):
    try:
        r = subprocess.run(ALERTS, capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    for line in reversed(r.stdout.splitlines()):
        if line in run["alerts_before"]:
            continue
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if (a.get("rule", {}).get("id") == "100004"
                and a.get("data", {}).get("srcip") == ATTACKER_IP
                and re.search(rf"\blab-{code}\b", a.get("full_log", ""))):
            return a
    return None


def read_alert_lines():
    try:
        r = subprocess.run(ALERTS, capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return set()
    return set(r.stdout.splitlines())


def watch_alerts():
    while True:
        with lock:
            code = run["code"]
            waiting = code and state["alert"] is None and (state["running"] or state["blocked"])
        a = find_alert(code) if waiting else None
        if a:
            rule = a["rule"]
            alert = {"id": rule["id"], "level": rule.get("level"),
                     "description": rule.get("description"),
                     "mitre": ", ".join(rule.get("mitre", {}).get("id", [])),
                     "srcip": ATTACKER_IP}
            with lock:
                if run["code"] != code:
                    continue
                state["alert"] = alert
                run["alert_raw"] = {k: a[k] for k in ("timestamp", "rule", "agent", "data", "full_log", "previous_output") if k in a}
            event("alert", f"Wazuh rule 100004 fired (level {alert['level']})")
        time.sleep(1)


def run_attack(code):
    global ready_at
    event("info", "Attack started: 10 SSH logins with wrong passwords")
    error = None
    try:
        p = subprocess.Popen(ATTACK, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        p.stdin.write(code + "\n")
        p.stdin.close()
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


def start(code):
    before = set(read_authlog() or ())
    alerts_before = read_alert_lines()
    with lock:
        if state["running"] or state["blocked"] or time.time() < ready_at or not state["firewall_ok"]:
            return None
        token = secrets.token_urlsafe(16)
        state.update(running=True, attempts=[], alert=None, events=[], error=None)
        run.update(code=code, token=token, before=before, alerts_before=alerts_before, log=[], alert_raw=None, iptables_blocked="")
    threading.Thread(target=run_attack, args=(code,), daemon=True).start()
    return token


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
            self.send(200, snapshot(self.headers.get("X-SOC-Run", "")))
        else:
            self.send(404, b"{}")

    def do_POST(self):
        if self.path != "/api/attack" or self.headers.get("X-SOC-Lab") != "1":
            self.send(404, b"{}")
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            code = json.loads(self.rfile.read(size))["code"] if 0 < size <= 200 else None
        except (ValueError, KeyError, TypeError):
            code = None
        if not isinstance(code, str) or not re.fullmatch(r"[a-z0-9]{3,12}", code):
            self.send(400, b"{}")
            return
        token = start(code)
        if token:
            self.send(202, json.dumps({"token": token}).encode())
        else:
            self.send(409, b"{}")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    threading.Thread(target=watch_firewall, daemon=True).start()
    threading.Thread(target=watch_alerts, daemon=True).start()
    threading.Thread(target=watch_authlog, daemon=True).start()
    print(f"SOC lab dashboard on http://{BIND}:{PORT}", flush=True)
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
