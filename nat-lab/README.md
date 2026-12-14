# Nat-Lab

The libtelio end-to-end suite: pytest tests that drive libtelio across NATs, DERP relays, VPN servers and Windows, macOS, Android and OpenWrt guests.

The lab itself (topology, images, guest helpers) and the framework the tests build on live in **natlab**, Nord Security's internal lab service. natlab is not public, so outside contributors cannot run the suite locally; CI runs it.

- Runner: [run_local.py](run_local.py) builds libtelio and runs the suite
- Tests: [tests/](tests), performance tests: [performance_tests/](performance_tests)
- What natlab runs: [.natlab.yml](../.natlab.yml) (the suite), [.natlab-perf.yml](../.natlab-perf.yml), [.natlab-coverage.yml](../.natlab-coverage.yml)
- Coding standards and tools: [pyproject.toml](pyproject.toml), authoring guidance: [guidelines.md](guidelines.md)

## How CI runs it

CI triggers natlab with this checkout, the build artifacts and a manifest. natlab places the manifest's `binaries` into the checkout, boots one lab per shard with only the guests that shard's tests need, and runs `pytest` against it. The manifest's `env`, plus `NATLAB_CONSUMER_MOUNT` and `NATLAB_LAB_DIR` (the lab's directory on the host), reach the tests' environment.

## Contents

- Quickstart
- Requirements
- Running tests locally
- Selecting tests with markers
- Formatting, linting, and type checking
- Dependency management
- Architecture
- Troubleshooting
- Repository layout tips

## Quickstart

Needs a natlab checkout and access to the registry its prebuilt images live in.

1. Install prerequisites

- Docker (Compose v2)
- Python as per [.python-version](.python-version) (cpython-3.11)
- uv (<https://docs.astral.sh/uv/>) and just (<https://just.systems/>)

1. Point at natlab and build libtelio

```bash
export NATLAB_DIR=/abs/path/to/natlab
export NATLAB_REGISTRY=<registry with natlab's prebuilt images>
uv sync
uv run ./run_local.py --notests
```

1. Prepare and start the lab

`--artifacts` must hold every `binaries` source in [.natlab.yml](../.natlab.yml) and must not be the checkout itself: natlab replaces the `dist` tree in the checkout with the one from `--artifacts`. Use absolute paths, because `--directory` runs natlab from `$NATLAB_DIR`.

```bash
rm -rf /tmp/natlab-artifacts && mkdir -p /tmp/natlab-artifacts && cp -a ../dist /tmp/natlab-artifacts/
uv run --directory "$NATLAB_DIR" natlab service prepare --lab labs/base \
    --consumer "$(cd .. && pwd)" --artifacts /tmp/natlab-artifacts \
    --project natlab --state /tmp/natlab-state.json
uv run --directory "$NATLAB_DIR" natlab --state /tmp/natlab-state.json start --build
```

Add `--skip windows --skip mac` (any service-name keyword) to `start` to leave out heavy guests.

1. Run the tests

```bash
export NATLAB_STATE=/tmp/natlab-state.json
uv run ./run_local.py --nobuild
```

`NATLAB_STATE` makes the run attach to the lab and gives the tests natlab's environment, `NATLAB_LAB_DIR` included.

1. Stop the lab

```bash
uv run --directory "$NATLAB_DIR" natlab --state /tmp/natlab-state.json down
```

## Requirements

- OS: Linux host with `/dev/kvm` for the VM guests; macOS hosts can run docker-only tests.
- Resources: builds are memory heavy, 16 GB RAM or more (see the warning in [python.main()](run_local.py)).

## Running tests locally

Use [run_local.py](run_local.py) to build and run the test-suite. Common flags:

- -o OS                Host OS for building binaries [linux|darwin]; default: linux
- --restart            Restart build container before building
- -k "expr"            Pytest -k expression
- -m "markexpr"        Pytest mark expression
- -x                   Stop on first failure
- -v                   Show live stdout from tests
- --reruns N           Rerun failures N times
- --count N            Repeat tests N times
- --windows            Include “windows” mark
- --mac                Include “mac” mark
- --linux-native       Include “linux_native” mark
- --utils              Include “utils” mark
- --moose              Build with moose features
- --nobuild            Skip building libtelio
- --notests            Skip running tests
- --notypecheck        Skip mypy
- --telio-debug        Use debug binaries (sets TELIO_BIN_PROFILE=debug)
- --no-verify-setup-correctness  Disable verification of setup correctness

### Examples

- Run default selection (excludes nat, windows, mac, linux_native, long, moose):

```bash
uv run python3 run_local.py
```

- Run a single test by name:

```bash
uv run python3 run_local.py -k test_direct_connection
```

- Run Windows-marked tests (requires Windows VM available to runners):

```bash
uv run python3 run_local.py --windows
```

- Run with debug libtelio and verbose output:

```bash
uv run python3 run_local.py --telio-debug -v
```

## Selecting tests with markers

Markers are defined in [pyproject.toml](pyproject.toml). Useful ones:

- nat           test only passes once before env restart
- windows       requires Windows VM
- mac           requires macOS VM
- linux_native  tests using native WireGuard on Linux
- long          long-running tests
- moose         requires build with “moose”
- ipv4 / ipv6 / ipv4v6
- utils
- libfirewall   requires `libfirewall.so` (see below)
- openwrt       requires OpenWrt VMs and locally built packages (see below)

### libfirewall tests

Tests marked `libfirewall` depend on `tests/uniffi/libfirewall.so` being present. Without it, the firewall is a no-op and these tests are automatically skipped at collection time.

In CI, `libfirewall.so` is downloaded and placed at `nat-lab/tests/uniffi/libfirewall.so` before tests run. For local runs, obtain the `.so` from the internal artifact registry and place it at that path manually.

### OpenWrt tests

In CI, nordvpnlite is installed on the OpenWrt VMs from the package feed served by `openwrt-cdn`.
For local runs the feed is skipped and the package is installed directly from `dist/openwrt/<profile>/<arch>/`: `x86_64/*.apk` for `openwrt-gw-01` and `mipsel/*.ipk` for `openwrt-gw-03`.
The host needs `/dev/kvm`.

```bash
uv run python3 run_local.py --openwrt
```

### To include a marker

```bash
uv run python3 run_local.py -m "utils"
```

By default, [python.get_pytest_arguments()](run_local.py) excludes nat, windows, mac, linux_native, long, moose unless you opt-in via flags.

## Formatting, linting, and type checking

- Using just:

```bash
just black && just isort && just autoflake
just mypy && just pylint
```

- Without just (equivalents):

```bash
uv run black .
uv run isort .
uv run autoflake -r -i .
uv run mypy .
uv run pylint .
```

Configuration lives in [pyproject.toml](pyproject.toml) for black, isort, autoflake, mypy, pylint, and pytest.

## Dependency management

All dependencies are locked. See [pyproject.toml](pyproject.toml).

- Install/Sync:

```bash
uv sync
```

- Lock (refresh lockfile):

```bash
uv lock
```

- Upgrade a dependency:
  - Edit [pyproject.toml](pyproject.toml)
  - Then:

```bash
uv sync
```

See uv docs for advanced flows.

## Architecture

When a natlab test is run, the actual test is run on the machine/VM/container that is acting as the test host, but it needs to interact with instances of libtelio on other containers/VMs. Otherwise, we wouldn't be able to enable VPN, check events, etc which are essential to having tests we can trust. In the past, we would start `tcli` on the relevant container/VM and then interact with it over stdout/stdin. Since libtelio v5 we are generating our FFI bindings with UniFFI, and with that we decided that it would be good to use the generated bindings in natlab as well to dogfood not just the libtelio functionality, but also the bindings themselves. Since natlab is written in python the natural choice was to have UniFFI generate python bindings and use those in natlab, but that meant that we need to change how we interact with the remote libtelio instances. We chose Pyro5 for those interactions.

In a nutshell, Pyro5 is a remote object library for python that allows two different python scripts that may or may not be running on different machines to interact as if they were part of the same script. Pyro5 connections have a `proxy` and a `remote`, where the `remote` has some functionality that the `proxy` needs to interact with. `proxy` and `remote` are disctinct roles in a connection and as such, for a single connection only one side can be `proxy` and only one side can be `remote`. That said, it is entirely possible to have multiple connections between two scripts, allowing either side of the connection to act as both `proxy` and `remote` at the same time. In natlab we are not using that kind of bidirectional connection so for us the separation of concern is clear: the test host is the `proxy` and the container/VM in which libtelio is running is the `remote`.

On the container/VM where libtelio is to be run, we execute `libtelio_remote.py` which dynamically loads the libtelio library (`libtelio.so` on linux, `libtelio.dylib` on macos and `telio.dll` on windows). It then starts a Pyro5 server, letting Pyro5 select an available port. That port is then written to stdout. The `remote` is started by a natlab test `Client` (from `telio.py`), which can pick up the port number by reading the port number from stdout, and creating a `LibtelioProxy` object (from `libtelio_proxy.py`) and pointing it at the IP of the relevant container/VM and the port it just picked up. This kind of port/service discovery is done to avoid port collisions, which was fairly common before when the ports were decided by the test host.

```mermaid
flowchart LR
    subgraph "Host process"
        proxy1[Proxy]
        proxy2[Proxy]
    end
    subgraph "Cone client 1"
        remote1["Remote(192.168.101.104:x)"]
    end
    subgraph "Windows VM 1"
        remote2["Remote(10.55.0.12:y)"]
    end
    proxy1 -->|"Call function"| remote1
    remote1 -->|"Return response"| proxy1
    proxy2 -->|"Call function"| remote2
    remote2 -->|"Return response"| proxy2
```

Pyro5 can't send arbitrary objects back and forth, only objects explicitly exposed over the Pyro5 layer. To still allow sending strongly typed classes between `proxy` and `remote`, there is a serialization implementation that will transparently convert to and from python dictionaries. In `serialization.py` there is a function `init_serialization` that will configure Pyro5 in the current python interpreter to be able to serialize and deserialize pretty much any object. Serializing is one by creating a dict that contains the class name and the data the object holds as a dict, and deserialization is the same but opposite. This way, we can send any objects back and forth without ever having to deal with serialization issues.

Libtelio emits boths logs and events during runtime that are potentially relevant for our natlab tests, so we need to be able to pick them up. On the `remote` where the libtelio instance is actually being run, it's as simple as implementing the `TelioLoggerCb` and `TelioEventCb` and using those to get the events out of libtelio. The logs that are picked up through the callback are directly written to file whereas the events are stored in a list. Each `Client` object (from `telio.py`, which keeps a `proxy` object) then continuously polls for events. The `proxy` can only fetch one event at a time, but when the polling is happening, the `proxy` will get all available events one by one, then wait one second, and then poll again. This way, we get all available events without having to wait more, but we're not burning resources by constantly polling. The 1s timeout could be reduced if necessary.

## Troubleshooting

- Containers failed to start
  - Use:

```bash
uv run --directory "$NATLAB_DIR" natlab --state /tmp/natlab-state.json status
uv run --directory "$NATLAB_DIR" natlab --state /tmp/natlab-state.json logs <service>
```

- Build killed (SIGKILL) / out of memory
  - Need >= 16 GB RAM or set:

```bash
export NATLAB_REDUCE_PARALLEL_LINKERS=1
```

- See warnings in [python.main()](run_local.py).
- Mismatch between project root HEAD and “triggered-ref”
  - You will see a warning if your local checkout differs from the expected tag/commit used by CI; see [python.verify_setup_correctness()](run_local.py). It’s safe to proceed for local iteration, but results might diverge from CI behavior.

## Repository layout tips

- Entrypoints
  - [run_local.py](run_local.py): local build and test driver
- Tests
  - [tests/](tests): pytest suite and utilities under [tests/utils/](tests/utils)
- Guidelines for writing tests
  - See [guidelines.md](guidelines.md) for best practices (parametrize, explicit assertions, event-based waits, cleanup discipline, use wrappers for external tools, etc.)

## CI notes

CI runs the suite on natlab from [.natlab.yml](../.natlab.yml); performance and coverage runs use [.natlab-perf.yml](../.natlab-perf.yml) and [.natlab-coverage.yml](../.natlab-coverage.yml).

## Logs and artifacts (enabling and locations)

### Enable full log capture

- Export before running tests:

```bash
export NATLAB_SAVE_LOGS=1
```

- This starts session-long tcpdump on core nodes at session start/end via [python.pytest_sessionstart()](tests/conftest.py) and [python.pytest_sessionfinish()](tests/conftest.py), which calls [python.start_tcpdump_processes()](tests/conftest.py) and aggregates artifacts.

### Per-test logs and pcaps

- Log directory per test is computed by [python.get_current_test_log_path()](tests/utils/testing.py), resulting in logs/&lt;test_name&gt;[_&lt;params&gt;]
- Python logger writes debug logs when NATLAB_SAVE_LOGS is set via [python.setup_logger()](tests/conftest.py)
  - File: logs/&lt;test_name&gt;[_&lt;params&gt;]/debug.log
- Per-connection pcaps are downloaded at the end of tcpdump contexts (per test) by [python.make_tcpdump()](tests/utils/tcpdump.py)
  - Files: logs/&lt;test_name&gt;[_&lt;params&gt;]/&lt;ConnectionTag&gt;.pcap
  - Name uniqueness handled by [python.find_unique_path_for_tcpdump()](tests/utils/tcpdump.py)
- Failed tests marked `windows` export all five standard Windows registry hives before fixture teardown and compress them into:
  - File: logs/&lt;test_name&gt;[_&lt;params&gt;]/windows_registry.zip
- Session local capture (host):
  - File: logs/local.pcap (created by [python.make_local_tcpdump()](tests/utils/tcpdump.py))

### Kernel and system logs (host and VMs)

- Before tests (if NATLAB_SAVE_LOGS is set) and after tests, [python.collect_kernel_logs()](tests/conftest.py) collects:
  - Host dmesg: logs/dmesg-before_tests.txt and logs/dmesg-after_tests.txt (from [python.save_dmesg_from_host()](tests/conftest.py))
  - Host audit: logs/audit_before_tests.log and logs/audit_after_tests.log (from [python.save_audit_log_from_host()](tests/conftest.py))
- Mac diagnostic reports (in CI or when NATLAB_COLLECT_MAC_DIAGNOSTIC_LOGS=1):
  - Directories: logs/system_diagnostic_reports and logs/user_diagnostic_reports (via [python.collect_mac_diagnostic_reports()](tests/conftest.py))

### Service logs

- DERP relays: logs/derp_01_relay.log, logs/derp_02_relay.log, logs/derp_03_relay.log via [python.collect_nordderper_logs()](tests/conftest.py)
- DNS servers: logs/dns_server_1.log, logs/dns_server_2.log via [python.collect_dns_server_logs()](tests/conftest.py)
- FakeFM (NLX): logs/fakefm.log via [python.save_fakefm_logs()](tests/conftest.py)

### Tcpdump internals (useful when customizing)

- Binary and host file paths are defined in [python.build_tcpdump_command()](tests/utils/tcpdump.py) and PCAP_FILE_PATH map at [python.PCAP_FILE_PATH](tests/utils/tcpdump.py)
- Windows captures use the in-box `pktmon` tool with `--comp all` (full packet size, all adapters including virtual ones; `--comp nics` misses them). pktmon only enumerates adapters at session start, so to catch libtelio's tunnel adapter (created later) we poll and roll the session — a single `pktmon stop && pktmon start` — when it appears, splitting capture into segments (see [python.PktmonCapture](tests/utils/tcpdump.py)). After download the segments are merged into one continuous `<guest>.pcap` and normalised by [python.merge_windows_pcaps()](tests/utils/tcpdump.py): the tunnel adapter's bare-IP packets are wrapped in Ethernet framing (else Wireshark shows them as malformed) and the SSH control channel is dropped. Best-effort throughout (raw segments are kept if the merge fails).

### Example: run a single test and keep all logs

```bash
export NATLAB_SAVE_LOGS=1
uv run python3 run_local.py -k test_direct_connection -v
```

  Output artifacts under logs/test_direct_connection*/ with debug.log, per-node pcaps, host local.pcap, and service/system logs.

## SSH access to VMs (dockur_* based)

- Credentials come from composition and SshConnection defaults:
  - Windows VMs: user bill / password gates (see [python.SshConnection.new_connection()](tests/utils/connection/ssh_connection.py))
    - IP: 192.168.150.54 (VM_WINDOWS_1) from [python.LAN_ADDR_MAP](tests/config.py)
    - Example:

```bash
ssh bill@192.168.150.54   # password: gates
```

- macOS VM: user root / password jobs (see [python.SshConnection.new_connection()](tests/utils/connection/ssh_connection.py))
  - IP: 192.168.154.54 from [python.LAN_ADDR_MAP](tests/config.py)
  - Example:

```bash
ssh root@192.168.154.54   # password: jobs
```

- Linux VMs (dockur_linux):
  - NLX VM: root / root at 10.0.100.51 ([python.LAN_ADDR_MAP](tests/config.py))

```bash
ssh root@10.0.100.51      # password: root
```

- Fullcone gateway VMs: root / root at 10.0.254.9 and 10.0.254.6 (services fullcone-gw-01/02)

```bash
ssh root@10.0.254.9       # password: root
ssh root@10.0.254.6       # password: root
```

- Notes:
  - On Linux hosts, Docker bridge subnets are reachable from the host (so you can SSH directly to 192.168.x.x and 10.0.x.x addresses).
  - Credentials for dockur_* images are set in natlab's `labs/base/docker-compose.yml`.

## Additional runtime toggles and setup checks (from conftest.py)

- Setup checks run before tests via [python.pytest_runtestloop()](tests/conftest.py).
- Pre-test cleanup runs via [python.pytest_runtest_setup()](tests/conftest.py).
- VM binary copying is handled during collection via [python._copy_vm_binaries_if_needed()](tests/conftest.py).
- See “Environment variables” for toggles and examples.

## Environment variables (cheat sheet)

- NATLAB_SAVE_LOGS
  - Enables session-long and per-test capture and artifact collection; see [python.pytest_sessionstart()](tests/conftest.py:450), [python.pytest_sessionfinish()](tests/conftest.py:459), [python.start_tcpdump_processes()](tests/conftest.py:540).
- NATLAB_SKIP_SETUP_CHECKS
  - Skips environment readiness checks run before tests; see [python.perform_setup_checks()](tests/conftest.py:283).
  - Usage:

```bash
export NATLAB_SKIP_SETUP_CHECKS=1
```

- ENABLE_NATLAB_PROCESS_CLEANUP
  - Enables privileged process cleanup before each test (disabled locally by default); invokes natlab's `labs/base/bin/cleanup_natlab_processes`.
  - Toggle executed via [python.kill_natlab_processes()](tests/conftest.py:303).
- NATLAB_COLLECT_MAC_DIAGNOSTIC_LOGS
  - Collects macOS diagnostic reports locally (outside CI); see [python.collect_mac_diagnostic_reports()](tests/conftest.py:519).
- NATLAB_REDUCE_PARALLEL_LINKERS
  - Lower parallel linkers during builds to reduce memory pressure; mentioned in Troubleshooting.
- TELIO_BIN_PROFILE
  - Controls which libtelio binaries paths are used by tests (release|debug). Automatically set by [python.get_pytest_arguments()](run_local.py:180) based on --telio-debug; may be overridden manually if needed.

## Known limitations and caveats

- macOS hosts
  - Docker Desktop lacks KVM; VM-backed services cannot run. Use `--skip` on `natlab start` as noted earlier.
  - Local host packet capture (tcpdump) may require sudo; nat-lab will add sudo automatically when needed in [python.make_local_tcpdump()](tests/utils/tcpdump.py:205).
- IPv6
  - natlab's “internet” network has IPv6 enabled. Ensure Docker daemon has IPv6 enabled if running IPv6 tests; otherwise disable IPv6-related markers.
- Security and networking impact
  - natlab uses Docker bridge networks with custom NAT/masquerade behavior that may affect firewalling/routing on your workstation.
- Windows as host
  - Full env (with nested virtualization) is not supported on native Windows hosts. Use a Linux host.

## Editor/IDE setup (to avoid import warnings)

- Use the uv-managed virtual environment as your interpreter:
  - After:

```bash
uv sync
```

Configure your editor to use:

- libtelio/nat-lab/.venv/bin/python (Linux/macOS)
- Run tools via uv to ensure correct sys.path and dependencies:
  - Examples:

```bash
uv run pytest -k test_direct_connection
uv run mypy .
uv run pylint .
```

## Python version pin

- Python interpreter is defined by [.python-version](.python-version) and currently pinned to cpython-3.11. Use that version for uv and local runs. Example with pyenv:

```bash
pyenv install -s 3.11.9
pyenv local 3.11.9
uv sync
```

## Pytest HTML report

- Nat-Lab enables pytest-html in [pyproject.toml](pyproject.toml) via addopts. Each run writes a self-contained HTML report to:
  - report.html (in the directory you run pytest from; when using run_local.py from Nat-Lab, the file is: libtelio/nat-lab/report.html)
- Open the report:
  - Linux: xdg-open report.html
  - macOS: open report.html
- Customize the output location or file name:
  - pytest --html=out/report.html --self-contained-html
- Notes:
  - The report includes captured logs, durations, and rerun status (if using --reruns). It’s portable for CI artifacts.
