# Appliance builder targets. Independent of the repo-root Makefile (hossctl / app-pack are untouched).
PY ?= python3
EXAMPLE := examples/hossfab.flatcar-4757.2.6-k3s-1.37.3.yaml

.PHONY: test test-scan-disk test-extract-quota test-qemu-harness test-config test-build test-jumpbox validate-example lint-installer
test: test-config test-scan-disk test-extract-quota test-qemu-harness test-installer test-build test-jumpbox lint-installer validate-example

test-config:
	cd tests && $(PY) -m unittest test_config test_artifacts

test-scan-disk:
	cd tests && $(PY) -m unittest test_scan_disk test_scan_formats

test-qemu-harness:
	cd tests && $(PY) -m unittest test_qemu_harness

test-installer:
	cd tests && $(PY) -m unittest test_installer test_installer_mounted_state test_installed_rehearsal

test-build:
	cd tests && $(PY) -m unittest test_build

test-jumpbox:
	cd tests && $(PY) -m unittest test_jumpbox test_jumpbox_host test_jumpbox_broker test_jumpbox_image_build test_jumpbox_topology test_jumpbox_ledger test_jumpbox_connection_slots test_jumpbox_connection_lifetime test_jumpbox_two_workers test_jumpbox_front_stage test_jumpbox_backend test_jumpbox_backend_runtime.BackendFixtureWiring test_jumpbox_topology_runtime.TopologyFixtureWiring \
	  test_jumpbox_topology_runtime.ControllerToolsetWiring test_jumpbox_topology_runtime.NodePreflightWiring \
	  test_jumpbox_topology_runtime.NodeControllerRootTests test_jumpbox_topology_runtime.NodeToolsetObservationWiring test_jumpbox_topology_runtime.ContainerCancelGuardTests test_jumpbox_mux_runtime.MuxLogic test_jumpbox_eight_pilot_runtime.EightPilotLogic
	@if [ "$$(uname -s)" = Linux ] && command -v timeout >/dev/null 2>&1; then \
	  cd tests && timeout --kill-after=15s 120s $(PY) -m unittest -v test_jumpbox_topology_runtime.ExecCancellationProbeTests; \
	else echo "NOTE: not Linux/GNU timeout; ExecCancellationProbeTests NOT run"; fi
	bash -n jumpbox/host/hoss-topology jumpbox/host/hoss-jumpbox jumpbox/image/entrypoint.sh jumpbox/image/build-image.sh jumpbox/image/hoss-backend-entry
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck -S warning jumpbox/host/hoss-topology jumpbox/host/hoss-jumpbox jumpbox/image/entrypoint.sh jumpbox/image/build-image.sh jumpbox/image/hoss-backend-entry; \
	else echo "NOTE: shellcheck is not installed; jumpbox shell lint NOT run"; fi

lint-installer:
	bash -n installer/hoss-install.sh
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck -S warning installer/hoss-install.sh; \
	else echo "NOTE: shellcheck is not installed; static lint NOT run (install it for a real check)"; fi

validate-example:
	$(PY) -m hossfab validate -f $(EXAMPLE)

# Needs no privilege: real tmpfs is mounted in a private user+mount namespace (skips if the host forbids it).
test-extract-quota:
	cd tests && $(PY) -m unittest test_extract_quota
