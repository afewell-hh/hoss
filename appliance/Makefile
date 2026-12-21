# Appliance builder targets. Independent of the repo-root Makefile (hossctl / app-pack are untouched).
PY ?= python3
EXAMPLE := examples/hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml

.PHONY: test test-config test-build validate-example lint-installer
test: test-config test-build lint-installer validate-example

test-config:
	cd tests && $(PY) -m unittest test_config

test-build:
	cd tests && $(PY) -m unittest test_build

lint-installer:
	bash -n installer/hoss-install.sh
	@command -v shellcheck >/dev/null && shellcheck -S warning installer/hoss-install.sh || echo "shellcheck not installed; skipped"

validate-example:
	$(PY) -m hossfab validate -f $(EXAMPLE)
