# Phase 3 — Network Analysis Report (template)

> Fill this in after the live capture. Do not mark Phase 3 complete
> in the README until the evidence below exists and is sanitized.

**Date (UTC):** YYYY-MM-DD
**Host / interface:** Ubuntu 24.04 lab VM, interface `___`
**Capture filter:** `udp port 53 or tcp port 80`
**Duration:** ___ minutes

## What was captured
- DNS queries: ___ unique domains
- HTTP hosts / User-Agents: ___

## Findings
| # | Finding | Severity | Evidence | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Long DNS name | Medium | `evidence/...` | Expected lab traffic / investigate |
| 2 | curl User-Agent | Low | `evidence/...` | Expected automation / investigate |

## False positives & tuning
What flagged but was legitimate, and how the analyzer should change.

## Conclusion
What this proves about DNS/HTTP visibility, and what I would alert
on in a real SOC (and what I would not, to avoid noise).
