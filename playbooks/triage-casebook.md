# Triage Casebook — five fictional cases, same seven questions

A playbook says what to do. This casebook shows how I decide: each case answers
the same seven questions, states what is **still unknown**, and ends with the
trap a careless analyst would fall into.

> **All cases are fictional exercises** written for this lab. Hosts, users and
> numbers are invented; IPs are RFC 5737 documentation addresses and domains
> are reserved examples. They are not real incidents and no scanner or EDR
> output is attached. Case 1 can be replayed with `make demo-scenarios`.

The seven questions:
1. What happened? 2. How severe? 3. What priority? 4. Which evidence supports it?
5. What is still to be investigated? 6. What is the next action? 7. Escalate? Whom and why?

---

## Case 1 — Many failed SSH logins from one IP

**Alert:** Wazuh rule `100002`, 6 failures from `203.0.113.45` against `ubuntu-web-01`, users `guest`, `root`, `admin`, `ubuntu`, `deploy`.

| # | Answer |
| :-- | :--- |
| 1 | Credential guessing (T1110): several usernames, seconds apart, from one external IP |
| 2 | Medium if only failures; **High if a login succeeded** |
| 3 | Decided by one check: did the same IP log in at or after the start of the alert window (including during the failures)? |
| 4 | `auth.log` timeline (UTC), usernames tried, cadence, IP not in the asset inventory |
| 5 | Any `Accepted` from this IP (variant 1b), reputation of the IP, other hosts hit by it |
| 6 | Block the source, keep watching for a success from it |
| 7 | No if only failures (ticket). **Yes, immediately**, if a login succeeded |

**Variant 1b** (`evidence/scenario-compromise-auth.log`): the same six failures are
followed at 03:13:04 by `Accepted password for deploy` from the same IP. The
verdict changes to *possible compromise*: isolate the host, kill the session,
rotate the credentials, check `authorized_keys`, cron and outbound connections,
and escalate to Tier 2 / the incident lead now. A normal login by `192.0.2.10`
earlier in that log is **not** related and must not trigger anything.

**Trap:** closing 1b as "blocked the IP, done". Blocking stops the next attempt;
it does nothing about a session that is already open.

---

## Case 2 — Antivirus alert on a workstation

**Alert:** endpoint protection on `WS-014` reports a generic trojan in `invoice_2026.zip`, in the user's Downloads folder. Action taken by the product: *quarantined*.

| # | Answer |
| :-- | :--- |
| 1 | A malicious-looking archive reached the endpoint and was caught; whether it ran before detection is not yet known |
| 2 | Medium while quarantined and not executed; **High if anything executed** |
| 3 | P2: contained by the product, but the delivery path may have reached other users |
| 4 | Detection name and action, file hash and path, download time, parent process of the download (browser or mail client) |
| 5 | Process-creation events for the archive's contents, outbound connections from `WS-014` after the download, how it arrived (mail gateway: who else received it?), the same hash on other hosts |
| 6 | Confirm quarantine succeeded, review the host timeline, look up the hash, search the fleet and the mail gateway for it |
| 7 | Not if quarantined, nothing executed and no other host has it (ticket, inform the user). **Yes** to Tier 2 / IR if there is execution, persistence, C2 traffic, or a second host |

**Trap:** trusting the word "quarantined" as proof that nothing happened. It says the file was removed, not that it never ran.

---

## Case 3 — Critical CVE on an internal server

**Alert:** the weekly scan reports CVE with CVSS 9.8 (remote code execution) in a library on `app-int-02`, an internal reporting server reachable only from the corporate VLAN. It is not listed in CISA KEV and no public exploit is known.

| # | Answer |
| :-- | :--- |
| 1 | A vulnerable component is installed on an internal asset; nothing indicates exploitation |
| 2 | High in the abstract (CVSS 9.8), moderate in context |
| 3 | **P2**, not P1: no internet exposure and no known exploitation. P1 if any of that changes |
| 4 | Scanner finding, network exposure from the firewall rules, asset role and data, KEV and exploit status checked today |
| 5 | Is the vulnerable code actually loaded and reachable? Can the VLAN be reached from VPN or user subnets? What data does the server hold? Is there a vendor fix or only a workaround? |
| 6 | Schedule the patch in the next maintenance window with a deadline, add a compensating control meanwhile (restrict the source subnets), re-check KEV on a schedule |
| 7 | To the asset owner, to approve the window. Not to incident response, because there is no incident. **Escalate** if it appears in KEV, a public exploit appears, or the host becomes reachable from outside |

**Trap:** sorting by CVSS only. The method is written out in
[`reports/cve-assessment.md`](../reports/cve-assessment.md) and implemented in
`scripts/triage_cves.py`.

---

## Case 4 — IP from a threat-intelligence feed seen in firewall logs

**Alert:** `198.51.100.77` appears in a threat-intelligence feed tagged "command and control". Firewall logs show `WS-021` connected to it 3 times yesterday, about 2 KB each, at regular intervals.

| # | Answer |
| :-- | :--- |
| 1 | An internal host talked to an address with a bad reputation, in a pattern that is regular |
| 2 | Medium now; High if the process is unknown or the pattern holds |
| 3 | P2, to be raised quickly: it is outbound, so the host started it |
| 4 | Feed entry (category, date added, confidence), firewall records (direction, bytes, timing), DNS queries made before the connection |
| 5 | Which process opened the connection (EDR / `ss -tnp`), whether the IP is shared hosting or a CDN, whether the listing predates the connection, other hosts contacting it, whether the pattern is beaconing |
| 6 | Enrich first (process, DNS name, other hosts), then decide. Do not isolate on a feed hit alone |
| 7 | Yes, to Tier 2, if the process is unknown, the interval stays regular, or a second host appears. If it is a known application on shared infrastructure: close with the evidence written down |

**Trap:** treating a feed match as a verdict. Feeds go stale and shared IPs get listed for their neighbours. It is a lead, not proof.

---

## Case 5 — SIEM alert with no sign of compromise

**Alert:** "multiple authentication failures" for the service account `svc-backup` from `192.0.2.50`, every 60 seconds since 08:00. 30 alerts so far.

| # | Answer |
| :-- | :--- |
| 1 | A known backup job is failing to authenticate on a fixed schedule |
| 2 | Low: no impact on confidentiality, integrity or availability beyond a failing backup |
| 3 | P3, but the backups themselves are failing, so the owner must hear today |
| 4 | Exactly one account and one source, even 60 s cadence, source in the inventory as the backup server, a credential rotation ticket from yesterday, no `Accepted` from any other host for this account |
| 5 | That nothing else uses `svc-backup` from another address, and that the owner confirms the rotation |
| 6 | Tell the backup owner to update the stored credential. Do not block the source: it is ours and blocking changes nothing |
| 7 | No escalation. **Yes** if a success for `svc-backup` ever appears from an address that is not the backup server |

Closed as a **false positive, with the evidence written in the ticket**, then a
tuning note: group repeated failures of one known account into a single alert.

**Trap:** closing on the feeling that "it looks like a job". Close it on the
inventory entry, the change ticket and the owner's confirmation, and write them down.

---

## What I would do differently with more time

- Replace the invented numbers with real ones from a larger log set.
- Add a failures-then-success correlation rule in Wazuh. Its proposal and the
  steps to validate it are in [`detections/README.md`](../detections/README.md).
