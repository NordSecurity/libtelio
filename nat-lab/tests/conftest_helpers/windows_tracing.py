"""Opt-in tracing on the Windows VM around each windows test.

Meant for finding out what removes and re-creates the WireGuard adapter during a
test. Enabled by listing tracers in NATLAB_WINDOWS_TRACE (comma separated, or
"all"), e.g. NATLAB_WINDOWS_TRACE=regaudit. Each tracer is a script from
data/windows_tracing, started before the test and stopped after its teardown;
its output files are saved to the test log directory with a "windows_" prefix.
"""

import asyncio
import os
import pytest
from dataclasses import dataclass
from tests.utils.connection import Connection, ConnectionTag
from tests.utils.connection_util import new_connection_raw
from tests.utils.logger import log
from tests.utils.process import ProcessExecError
from tests.utils.testing import get_current_test_log_path
from typing import List

WINDOWS_TRACE_ENV = "NATLAB_WINDOWS_TRACE"
WINDOWS_TRACE_TIMEOUT_S = 180
WINDOWS_TRACE_VM_DIR = "C:\\Windows\\Temp\\natlab-trace"
WINDOWS_TRACE_SCRIPTS_DIR = os.path.normpath(
    os.path.join(os.path.dirname(__file__), "..", "..", "data", "windows_tracing")
)


@dataclass(frozen=True)
class WindowsTracer:
    name: str
    script: str
    # Files the script's Stop action leaves in WINDOWS_TRACE_VM_DIR
    outputs: tuple[str, ...]
    # Files the script needs next to it on the VM
    resources: tuple[str, ...] = ()


WINDOWS_TRACERS = [
    WindowsTracer(
        "regaudit", "regaudit.ps1", ("regaudit.csv", "regaudit.evtx", "tasklist.csv")
    ),
    WindowsTracer("pnp", "pnp.ps1", ("pnp-events.csv", "pnp-devices.txt")),
    WindowsTracer("wpr", "wpr.ps1", ("wpr.etl",), resources=("wireguard.wprp",)),
]


def enabled_windows_tracers() -> List[WindowsTracer]:
    names = {
        name.strip()
        for name in os.environ.get(WINDOWS_TRACE_ENV, "").split(",")
        if name.strip()
    }
    if "all" in names:
        return list(WINDOWS_TRACERS)
    unknown = names - {tracer.name for tracer in WINDOWS_TRACERS}
    if unknown:
        log.warning("Unknown %s entries: %s", WINDOWS_TRACE_ENV, sorted(unknown))
    return [tracer for tracer in WINDOWS_TRACERS if tracer.name in names]


def _vm_path(file_name: str) -> str:
    return f"{WINDOWS_TRACE_VM_DIR}\\{file_name}"


async def _powershell(connection: Connection, command: str) -> None:
    await connection.create_process(
        ["powershell", "-NoProfile", "-Command", command], quiet=True
    ).execute()


async def _run_tracer(
    connection: Connection, tracer: WindowsTracer, action: str
) -> None:
    process = await connection.create_process(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            _vm_path(tracer.script),
            "-Action",
            action,
            "-OutDir",
            WINDOWS_TRACE_VM_DIR,
        ],
        quiet=True,
    ).execute()
    output = process.get_stdout().strip()
    if output:
        log.info("[%s] %s: %s", tracer.name, action, output)


class WindowsTracing:
    """Runs the tracers enabled by NATLAB_WINDOWS_TRACE around windows tests."""

    def __init__(self) -> None:
        self._tracers = enabled_windows_tracers()
        self._started: List[WindowsTracer] = []

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_setup(self, item):
        if self._tracers and item.get_closest_marker("windows"):
            # Needs a new event loop: the test's one does not exist yet.
            asyncio.run(self._run_with_timeout(self._start(), "start", item.nodeid))
        yield

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_teardown(
        self, item, nextitem
    ):  # pylint: disable=unused-argument
        # Stop after fixture teardown, so removal of the adapter is traced too.
        try:
            yield
        finally:
            if self._started:
                asyncio.run(self._run_with_timeout(self._stop(), "stop", item.nodeid))

    @staticmethod
    async def _run_with_timeout(coroutine, action: str, nodeid: str) -> None:
        try:
            await asyncio.wait_for(coroutine, WINDOWS_TRACE_TIMEOUT_S)
        except Exception as e:  # pylint: disable=broad-exception-caught
            log.warning("Failed to %s Windows tracing for %s: %r", action, nodeid, e)

    async def _start(self) -> None:
        async with new_connection_raw(
            ConnectionTag.VM_WINDOWS_1, prepare=False
        ) as connection:
            await _powershell(
                connection,
                f"New-Item -ItemType Directory -Force -Path '{WINDOWS_TRACE_VM_DIR}' | Out-Null",
            )
            for tracer in self._tracers:
                try:
                    for file_name in (tracer.script, *tracer.resources):
                        await connection.upload_file(
                            os.path.join(WINDOWS_TRACE_SCRIPTS_DIR, file_name),
                            _vm_path(file_name),
                        )
                    # Recorded first: a Start that fails half way still needs a Stop.
                    self._started.append(tracer)
                    await _run_tracer(connection, tracer, "Start")
                except ProcessExecError as e:
                    log.warning("[%s] failed to start: %s", tracer.name, e.stderr)

    async def _stop(self) -> None:
        log_dir = get_current_test_log_path()
        os.makedirs(log_dir, exist_ok=True)
        try:
            async with new_connection_raw(
                ConnectionTag.VM_WINDOWS_1, prepare=False
            ) as connection:
                for tracer in self._started:
                    try:
                        await _run_tracer(connection, tracer, "Stop")
                    except ProcessExecError as e:
                        log.warning("[%s] failed to stop: %s", tracer.name, e.stderr)
                    for output in tracer.outputs:
                        try:
                            await connection.download(
                                _vm_path(output),
                                os.path.join(log_dir, f"windows_{output}"),
                            )
                        except Exception as e:  # pylint: disable=broad-exception-caught
                            log.warning(
                                "[%s] failed to download %s: %r", tracer.name, output, e
                            )
                outputs = ", ".join(
                    f"'{_vm_path(output)}'"
                    for tracer in self._started
                    for output in tracer.outputs
                )
                await _powershell(
                    connection,
                    f"Remove-Item -Force -ErrorAction SilentlyContinue -Path {outputs}",
                )
        finally:
            self._started.clear()
