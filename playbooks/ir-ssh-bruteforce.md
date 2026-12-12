# Incident Response Playbook — SSH Brute-Force Attempt (`T1110`)

**Framework Reference:** NIST SP 800-61 Rev. 2 | **MITRE ATT&CK:** TA0006 (Credential Access) / T1110 (Brute Force)

**Severity:** Medium by default; High if a login succeeds, the source is a known malicious IP, or the target is a privileged account.

## 1. Preparation
- Ensure `auditd` and Wazuh agent are active on Linux endpoints, forwarding `/var/log/auth.log` events to the SIEM.
- Enforce baseline SSH hardening (`PermitRootLogin no`, key-based authentication, `MaxAuthTries 3`).

## 2. Detection & Analysis (Triage)
- **Trigger:** More than 5 failed SSH authentication events from a single source IP within 5 minutes.
- **Example log (illustrative):**
  ```text
  Dec  1 03:12:45 ubuntu sshd[1234]: Failed password for root from 203.0.113.10 port 52341 ssh2
  Dec  1 03:12:47 ubuntu sshd[1234]: Failed password for root from 203.0.113.10 port 52341 ssh2
  Dec  1 03:12:49 ubuntu sshd[1234]: Failed password for root from 203.0.113.10 port 52341 ssh2
  ```
  `203.0.113.10` is a TEST-NET documentation address, used here only as an example.
- **Proposed Wazuh detection rule (for Phase 4):**
  ```xml
  <!-- Example only — to be tested after the Wazuh deployment in Phase 4 -->
  <rule id="100002" level="10">
    <if_matched_sid>5716</if_matched_sid>
    <same_source_ip />
    <frequency>5</frequency>
    <timeframe>300</timeframe>
    <description>SSH brute-force attempt: 5 failed logins from the same IP in 5 minutes.</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
  ```
- **Evidence Collection:**
  - Extract source IP, target username, port, and timestamps (standardized in **UTC**).
  - Check threat intelligence feeds (AbuseIPDB, VirusTotal) for external source IPs.
  - Verify whether any `Accepted password` or `Accepted publickey` event followed the failed attempts.

**Timeline template (UTC):**

| Time (UTC) | Event | Source IP | Target user |
| :--- | :--- | :--- | :--- |
| 03:12:45 | Failed SSH login | 203.0.113.10 | root |
| 03:12:47 | Failed SSH login | 203.0.113.10 | root |

## 3. Containment
- **If external and unauthorized:** Block source IP at perimeter firewall (`FortiGate`/`UFW`) and enable `fail2ban` rate-limiting.
- **If compromise is confirmed:** Isolate the host via EDR, terminate active suspicious sessions (`pkill -u <user>`), and rotate affected credentials/SSH keys immediately.

## 4. Eradication & Recovery
- Audit `~/.ssh/authorized_keys`, `/etc/passwd`, `crontab`, and `systemd` services for unauthorized persistence.
- Restore clean configuration baselines and re-enable normal network access after validation.

## 5. Lessons Learned
- Document timeline, root cause, and detection tuning opportunities in the incident ticket.
