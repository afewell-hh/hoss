# Appliance builder targets. Independent of the repo-root Makefile (hossctl / app-pack are untouched).
PY ?= python3
EXAMPLE := examples/hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml

.PHONY: test test-scan-disk test-extract-quota test-qemu-harness test-config test-build test-apps validate-example lint-installer
test: test-config test-scan-disk test-extract-quota test-extract-quota test-qemu-harness test-installer test-build lint-installer validate-example

test-config:
	cd tests && $(PY) -m unittest test_config test_artifacts

test-scan-disk:
	cd tests && $(PY) -m unittest test_scan_disk test_scan_formats

test-qemu-harness:
	cd tests && $(PY) -m unittest test_qemu_harness

test-installer:
	cd tests && $(PY) -m unittest test_installer

test-build:
	cd tests && $(PY) -m unittest test_build

# Linux with Helm, jq, curl and GNU timeout; CI additionally rejects skipped tests.
test-apps:
	cd apps && $(PY) -m unittest discover -s tests -p 'test_*.py'

lint-installer:
	bash -n installer/hoss-install.sh
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck -S warning installer/hoss-install.sh; \
	else echo "NOTE: shellcheck is not installed; static lint NOT run (install it for a real check)"; fi

validate-example:
	$(PY) -m hossfab validate -f $(EXAMPLE)

# Needs no privilege: real tmpfs is mounted in a private user+mount namespace (skips if the host forbids it).
test-extract-quota:
	cd tests && $(PY) -m unittest test_extract_quota
