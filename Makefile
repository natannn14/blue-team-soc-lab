.PHONY: audit report test wazuh-test analyze-sample demo demo-scenarios triage

audit:
	python3 scripts/audit_hardening.py

test:
	python3 -m unittest discover -s tests -v

# Needs docker or podman; pulls about 1 GB the first time.
wazuh-test:
	python3 scripts/wazuh_engine_check.py

analyze-sample:
	python3 scripts/analyze_capture.py evidence/sample-tcpdump.txt

demo:
	python3 scripts/demo.py

# Plain-language HTML report: make report [LOG=ssh.log]
report:
	python3 scripts/report.py $(LOG)

# Same detection, four different outcomes: the verdict depends on what happened next.
demo-scenarios:
	python3 scripts/demo.py evidence/sample-auth.log
	python3 scripts/demo.py evidence/scenario-compromise-auth.log
	python3 scripts/demo.py evidence/scenario-typo-auth.log --expect-no-alert
	python3 scripts/demo.py evidence/scenario-known-scanner-auth.log --known 198.51.100.20

# Prioritize a Trivy JSON report by context: make triage SCAN=scan.json CONTEXT=context.json
triage:
	python3 scripts/triage_cves.py $(SCAN) --context $(CONTEXT)
