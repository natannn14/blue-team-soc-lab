# Phase 4 Runbook — Wazuh SIEM & Brute-Force Detection

**Goal:** deploy Wazuh single-node with Docker, onboard a Linux agent,
install the SSH brute-force rule from `detections/`, simulate failed
logins against my own lab host, and capture the dashboard alert with a
UTC timeline. Status: completed 2026-12-15
([report](../reports/phase4-siem-detection.md)); the steps stay here to repeat it.

**MITRE ATT&CK:** T1110 Brute Force (TA0006 Credential Access)

## Topology (my lab)

```text
PC (wired, stays on)                    ThinkPad T14 Gen 2 (16 GB RAM)
Wazuh Manager + Indexer + Dashboard  <-  Wazuh Agent + Auditd + SSH server
Docker single-node stack                 Linux endpoint being monitored
        ^                                        |
        |________ simulation: failed SSH ________|
                  from PC to ThinkPad (lab only)
```

- The SIEM is separate from the monitored endpoint, like a real SOC.
- Reserve a fixed LAN IP for the PC (DHCP reservation or static IP),
  so the agent always finds the manager.
- Firewall on the PC: allow 1514/1515 only from the ThinkPad's LAN IP,
  dashboard 443 only on the LAN. Never port-forward any of this to
  the internet.
- The ThinkPad stays light for classes/study; the PC trains infra
  skills (Docker, networking, volumes, backup, firewall).

## Prerequisites (official Wazuh requirements)
- At least **4 CPU cores, 8 GB RAM, 50 GB disk** for the Docker host
- Docker Engine + Docker Compose (latest stable)
- Linux host/VM I own; ports 443, 1514, 1515 and 55000 free locally
- Do not expose the dashboard/API to the internet for this lab

Check before starting:
```bash
nproc; free -h; df -h; docker --version; docker compose version
sysctl vm.max_map_count   # needs at least 262144
sudo sysctl -w vm.max_map_count=262144
```

## 1. Get the official single-node stack
Use the official Wazuh Docker repository, stable 4.14 branch.
Do not copy a random compose file from a blog.
```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.11
cd wazuh-docker/single-node/
```

## 2. Generate certificates
```bash
docker compose -f generate-indexer-certs.yml run --rm generator
```

## 3. Start the stack
```bash
docker compose up -d
docker compose ps   # wait until indexer, manager, dashboard are healthy
```
Dashboard: `https://localhost` (self-signed certificate warning is
expected in a local lab). Change default credentials immediately and
never commit them to this repo.

## 4. Onboard the Linux agent
Follow the dashboard's agent deployment instructions for the ThinkPad
Fedora endpoint (RPM agent package), pointing the agent at the PC's fixed LAN IP. Confirm the
agent shows as **Active** and that SSH auth events arrive. On the
Fedora ThinkPad those are in `/var/log/secure` and
`journalctl -u sshd`, not `/var/log/auth.log` (Debian/Ubuntu path).

## 5. Install the detection rule
Copy `detections/wazuh-ssh-bruteforce.xml` into the manager's local
rules **as `0279-ssh-bruteforce.xml`**, validate, and restart the manager. The name matters:
rule files load by name, and under a later one the stock `40112` misses a login after this
alert ([details](deploy-100002-load-order.md)). Keep only one copy installed.
```bash
# Paths depend on the deployment; confirm in the Wazuh docs for 4.14.
# Rule: 5 failed SSH logins / same IP / 5 minutes -> level 10, T1110
```

## 6. Simulate (own lab host only)
```bash
# Run from the PC, targeting the ThinkPad's LAN IP (example below):
./scripts/simulate_ssh_failures.sh 192.168.1.60 labuser
```
The script refuses public IPs, asks for confirmation, and makes a
fixed 6 attempts. Record start/end times in UTC.

## 7. Validate and capture evidence
- [ ] Dashboard alert screenshot (sanitized, no credentials/IPs of others)
- [ ] UTC timeline: first failure, threshold crossed, alert time,
      triage decision, containment action
- [ ] Confirm no successful login followed the failures
- [ ] Note false positives and tuning (NAT, scanners, stale keys)
- [ ] Fill `reports/phase4-siem-detection.md` from the template

## 8. Teardown
```bash
docker compose down        # keep volumes
# docker compose down -v   # only if deleting the whole lab
```

## Troubleshooting
- Indexer exits / unhealthy: usually `vm.max_map_count` or RAM.
- Dashboard unreachable: check `docker compose ps` health and port 443.
- Agent not active: manager address, ports 1514/1515, agent key/enrollment.
- No alert: rule not loaded, wrong `if_matched_sid` for the version,
  or failures below the 5-in-5-minutes threshold.
