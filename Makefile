.PHONY: audit test analyze-sample

audit:
	python3 scripts/audit_hardening.py

test:
	python3 -m unittest discover -s tests -v

analyze-sample:
	python3 scripts/analyze_capture.py evidence/sample-tcpdump.txt
