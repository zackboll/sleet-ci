.PHONY: test lint check
test:
	python3 -m unittest discover -s tests -v

lint:
	for script in scripts/*.sh; do bash -n "$$script" || exit; done
	python3 scripts/tools.py actionlint

check: test lint