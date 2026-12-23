# Register helpers_fixtures once here so individual test modules don't need to
# repeat it (which caused PytestWarning: Plugin already registered).
import asyncio
import logging
import os
import Pyro5  # type: ignore
import pytest
import signal
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from tests.conftest_helpers.log_collection import collect_logs, collect_kernel_logs
from tests.conftest_helpers.pretest import (
    perform_pretest_cleanups,
    copy_vm_binaries_if_needed,
    start_tcpdump_processes,
    WindowsLeftoverGuard,
)
from tests.conftest_helpers.setup_checks import (
    perform_setup_checks,
    check_gateway_connectivity,
    check_all_containers_running,
    get_session_vm_marks,
)
from tests.conftest_helpers.sharding import select_for_this_shard
from tests.helpers import SetupParameters
from tests.log_collector import LOG_COLLECTORS, save_windows_registry_snapshot
from tests.utils.bindings import TelioAdapterType
from tests.utils.connection import ConnectionTag
from tests.utils.connection_util import new_connection_raw
from tests.utils.logger import log
from tests.utils.router import IPStack
from tests.utils.testing import get_current_test_log_path
from tests.utils.vm.vm_health import VmDeadError, vm_dead_reason

pytest_plugins = ["tests.helpers_fixtures"]

DERP_SERVER_1_ADDR = "http://10.0.10.1:8765"
DERP_SERVER_2_ADDR = "http://10.0.10.2:8765"
DERP_SERVER_3_ADDR = "http://10.0.10.3:8765"
DERP_SERVER_1_SECRET_KEY = "yBTYHj8yPlG9VtMYMwJSRHdzNdyAlVXGc6X2xJkjfHQ="
DERP_SERVER_2_SECRET_KEY = "2NgALOCSKJcDxwr8MtA+6lYbf7b98KSdAROGoUwZ1V0="

SETUP_CHECK_TIMEOUT_S = 30
SETUP_CHECK_RETRIES = 5
SETUP_CHECK_CONNECTIVITY_TIMEOUT = 60
SETUP_CHECK_CONNECTIVITY_RETRIES = 1
GW_CHECK_CONNECTIVITY_TIMEOUT = 30
GW_CHECK_CONNECTIVITY_RETRIES = 2
SETUP_CHECK_MAC_COLLISION_TIMEOUT_S = 300
SETUP_CHECK_MAC_COLLISION_RETRIES = 1
SETUP_CHECK_ARP_CACHE_TIMEOUT_S = 300
SETUP_CHECK_ARP_CACHE_RETRIES = 1
SETUP_CHECK_DUPLICATE_IP_TIMEOUT_S = 60
SETUP_CHECK_DUPLICATE_IP_RETRIES = 1

SESSIONFINISH_CLEANUP_TIMEOUT_S = 600

CURRENT_TEST_LOG_FILE = None
_LIBFIREWALL_SO = os.path.join(os.path.dirname(__file__), "uniffi", "libfirewall.so")

TEARDOWN_PHASE_TIMEOUT_S = 300
COLLECT_ALL_LOGS_TIMEOUT_S = TEARDOWN_PHASE_TIMEOUT_S - 60
WINDOWS_REGISTRY_SNAPSHOT_TIMEOUT_S = 180


@dataclass
class _SessionState:
    runner: asyncio.Runner | None = None
    exit_stack: AsyncExitStack | None = None
    current_test_log_file: logging.FileHandler | None = None
    vm_marks: set[str] = field(default_factory=set)


_SESSION = _SessionState()


def _cancel_all_tasks(loop: asyncio.AbstractEventLoop):
    to_cancel = asyncio.tasks.all_tasks(loop)
    if not to_cancel:
        return

    for task in to_cancel:
        task.print_stack()
        task.cancel()

    loop.run_until_complete(asyncio.tasks.gather(*to_cancel, return_exceptions=True))

    for task in to_cancel:
        if task.cancelled():
            continue
        if task.exception() is not None:
            loop.call_exception_handler(
                {
                    "message": "unhandled exception during asyncio.run() shutdown",
                    "exception": task.exception(),
                    "task": task,
                }
            )


@pytest.fixture(scope="function")
def event_loop():
    loop = asyncio.get_event_loop_policy().new_event_loop()
    try:
        yield loop
    finally:
        try:
            _cancel_all_tasks(loop)
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.run_until_complete(loop.shutdown_default_executor())
        finally:
            asyncio.events.set_event_loop(None)
            loop.close()


# Keep in mind that Windows can consider the filesize too big if parameters are not stripped
def _setup_parameters_id(val: SetupParameters) -> str:
    short_conn_tag_name = val.connection_tag.name.removeprefix("DOCKER_")
    param_id = f"{short_conn_tag_name}-{val.adapter_type_override.name.replace('_', '') if val.adapter_type_override is not None else ''}"
    if val.features.direct is not None and val.features.direct.providers is not None:
        for provider in val.features.direct.providers:
            param_id += f"-{provider.name}"
    return param_id


def _ipstack_id(val: IPStack) -> str:
    return {
        IPStack.IPv4: "IPv4",
        IPStack.IPv4v6: "IPv4v6",
        IPStack.IPv6: "IPv6",
    }.get(val, "")


def pytest_make_parametrize_id(config, val):
    param_id = ""
    if isinstance(val, (list, tuple)):
        for v in val:
            res = pytest_make_parametrize_id(config, v)
            if isinstance(res, str) and res != "":
                param_id += f"-{res}"
        param_id = f"{param_id[1:]}"
    elif isinstance(val, (SetupParameters,)):
        param_id = _setup_parameters_id(val)
    elif isinstance(val, (ConnectionTag,)):
        param_id = val.name.removeprefix("DOCKER_")
    elif isinstance(val, (TelioAdapterType,)):
        param_id = val.name.replace("_", "")
    elif isinstance(val, IPStack):
        param_id = _ipstack_id(val)
    elif isinstance(val, str):
        if len(val) > 16:
            param_id = f"{val[:14]}.."
        else:
            param_id = val
    else:
        return None
    return param_id


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items):
    libfirewall_missing = not os.path.exists(_LIBFIREWALL_SO)
    for item in items:
        # Apply 5 minutes timeout to windows tests (due to constant lag)
        if item.get_closest_marker("windows"):
            item.add_marker(pytest.mark.timeout(300))
        if libfirewall_missing and item.get_closest_marker("libfirewall"):
            item.add_marker(pytest.mark.skip(reason="libfirewall.so not available"))

    # Keep only this shard's slice. trylast, so pytest's own -m deselection has
    # already run and every shard is dividing up an identical set of items.
    mine, others, summary = select_for_this_shard(items)
    if summary is None:
        return
    log.info(summary)
    items[:] = mine
    if others:
        config.hook.pytest_deselected(items=others)


def _vm_death(error: BaseException | None) -> VmDeadError | None:
    """The VmDeadError among `error`, its causes and contexts, and grouped exceptions."""
    pending, seen = [error], set()
    while pending:
        e = pending.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, VmDeadError):
            return e
        pending += [e.__cause__, e.__context__]
        # Exception groups (3.11+; requires-python is 3.10, so not by type)
        pending += [
            g for g in getattr(e, "exceptions", ()) if isinstance(g, BaseException)
        ]
    return None


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):  # pylint: disable=unused-argument
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)

    # A dead VM fails every later test using it, each after its own timeouts: stop after this
    # one instead (like -x), so the session's teardown and log collection still run
    vm_death = _vm_death(call.excinfo.value) if call.excinfo is not None else None
    if vm_death is not None:
        log.error("Stopping the session: %s", vm_death)
        item.session.shouldstop = f"VM died: {vm_death}"
        return

    if (
        rep.failed
        and item.get_closest_marker("windows")
        and os.environ.get("NATLAB_SAVE_LOGS")
        and not getattr(item, "windows_registry_snapshot_collected", False)
    ):
        item.windows_registry_snapshot_collected = True
        try:
            assert _SESSION.runner

            async def collect_registry_snapshot():
                async with new_connection_raw(
                    ConnectionTag.VM_WINDOWS_1, prepare=False
                ) as connection:
                    await save_windows_registry_snapshot(connection)

            _SESSION.runner.run(
                asyncio.wait_for(
                    collect_registry_snapshot(),
                    timeout=WINDOWS_REGISTRY_SNAPSHOT_TIMEOUT_S,
                )
            )
        except Exception as e:  # pylint: disable=broad-exception-caught
            log.warning("Failed to collect Windows registry snapshot: %s", e)


def pytest_runtestloop(session):
    if session.config.option.collectonly:
        return

    _SESSION.vm_marks = get_session_vm_marks(session.items)

    if "NATLAB_SKIP_SETUP_CHECKS" not in os.environ:
        is_container_running: dict[ConnectionTag, bool] = asyncio.run(
            check_all_containers_running()
        )

        if not asyncio.run(
            perform_setup_checks(is_container_running, _SESSION.vm_marks)
        ):
            pytest.exit("Setup checks failed, exiting ...")

    if "NATLAB_SAVE_LOGS" in os.environ:
        asyncio.run(
            collect_kernel_logs(
                "before_tests",
                _SESSION.vm_marks,
            )
        )

    asyncio.run(copy_vm_binaries_if_needed(_SESSION.vm_marks))


def _test_uses_upnp(item) -> bool:
    """Whether the test exercises a UPNP gateway, so miniupnpd needs a pre-reset.

    Errs on the side of running the reset: only confidently-non-UPNP tests skip it.
    """

    def contains_upnp(value) -> bool:
        if isinstance(value, ConnectionTag):
            return "UPNP" in value.name
        if isinstance(value, SetupParameters):
            tag = getattr(value, "connection_tag", None)
            return isinstance(tag, ConnectionTag) and "UPNP" in tag.name
        if isinstance(value, (list, tuple, set)):
            return any(contains_upnp(v) for v in value)
        return False

    try:
        params = getattr(getattr(item, "callspec", None), "params", {}) or {}
        if any(contains_upnp(v) for v in params.values()):
            return True
        return "upnp" in item.nodeid.lower()
    except Exception:  # pylint: disable=broad-exception-caught
        return True


def pytest_runtest_setup(item):
    # Catch a guest that died in an earlier test before this one spends its timeouts on it
    if item.get_closest_marker("windows"):
        reason = asyncio.run(vm_dead_reason(ConnectionTag.VM_WINDOWS_1))
        if reason is not None:
            pytest.exit(f"VM died before {item.nodeid}: {reason}", returncode=3)
    asyncio.run(perform_pretest_cleanups(reset_upnp=_test_uses_upnp(item)))


def pytest_runtest_teardown(item, nextitem):  # pylint: disable=unused-argument
    if os.environ.get("NATLAB_SAVE_LOGS") is None:
        return

    log.info(
        "Running post-test log collection for %s, tasks: %d",
        item.reportinfo()[2],
        len(LOG_COLLECTORS),
    )

    assert _SESSION.runner

    async def collect_logs_for(log_collector):
        try:
            async with new_connection_raw(
                log_collector.tag, prepare=False
            ) as connection:
                await log_collector.cleanup(connection)
        except Exception as e:  # pylint: disable=broad-exception-caught
            log.warning(
                "[%s] post-test log collection failed for %s: %s",
                log_collector.node_name,
                log_collector.tag,
                e,
            )

    async def collect_all_logs():
        try:
            await asyncio.wait_for(
                asyncio.gather(*(collect_logs_for(lc) for lc in LOG_COLLECTORS)),
                timeout=COLLECT_ALL_LOGS_TIMEOUT_S,
            )
        except asyncio.TimeoutError:
            log.warning(
                "Post-test log collection timed out after %ss, some logs may be missing",
                COLLECT_ALL_LOGS_TIMEOUT_S,
            )

    try:
        _SESSION.runner.run(collect_all_logs())
    finally:
        LOG_COLLECTORS.clear()
        if _SESSION.current_test_log_file:
            _SESSION.current_test_log_file.flush()
            log.removeHandler(_SESSION.current_test_log_file)
            _SESSION.current_test_log_file.close()
        _SESSION.current_test_log_file = None

    log.info("Post-test log collection completed for %s", item.reportinfo()[2])


SETUP_PHASE_TIMEOUT_S = 300


class _PhaseTimeout:
    @staticmethod
    def _arm(seconds, phase, nodeid):
        def _fire(signum, frame):  # pylint: disable=unused-argument
            raise TimeoutError(f"{phase} exceeded {seconds}s for {nodeid}")

        old = signal.signal(signal.SIGALRM, _fire)
        signal.setitimer(signal.ITIMER_REAL, seconds, seconds)
        return old

    @staticmethod
    def _disarm(old):
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_setup(self, item):
        old = self._arm(SETUP_PHASE_TIMEOUT_S, "setup", item.nodeid)
        try:
            yield
        finally:
            self._disarm(old)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_teardown(
        self, item, nextitem
    ):  # pylint: disable=unused-argument
        old = self._arm(TEARDOWN_PHASE_TIMEOUT_S, "teardown", item.nodeid)
        try:
            yield
        finally:
            self._disarm(old)


def pytest_configure(config):
    config.pluginmanager.register(_PhaseTimeout())
    config.pluginmanager.register(WindowsLeftoverGuard())


# Session-long AsyncExitStack is created at session start and closed at session finish.
# pylint: disable=unused-argument
def pytest_sessionstart(session):
    setattr(Pyro5.config, "SERPENT_BYTES_REPR", True)
    if os.environ.get("NATLAB_SAVE_LOGS"):
        _SESSION.runner = asyncio.Runner()
        _SESSION.exit_stack = AsyncExitStack()
        if not _SESSION.runner.run(check_gateway_connectivity(_SESSION.exit_stack)):
            pytest.exit("Gateway nodes connectivity check failed, exiting ...")
        _SESSION.runner.run(
            start_tcpdump_processes(
                _SESSION.exit_stack,
            )
        )


# pylint: disable=unused-argument
def pytest_sessionfinish(session, exitstatus):
    if os.environ.get("NATLAB_SAVE_LOGS") is None or session.config.option.collectonly:
        return

    if _SESSION.runner is not None:
        try:
            if _SESSION.exit_stack is not None:
                _SESSION.runner.run(
                    asyncio.wait_for(
                        _SESSION.exit_stack.aclose(),
                        SESSIONFINISH_CLEANUP_TIMEOUT_S,
                    )
                )
        except Exception as e:  # pylint: disable=broad-exception-caught
            log.warning("Session exit_stack aclose failed/timed out: %s", e)
        finally:
            _SESSION.runner.close()

    try:
        asyncio.run(
            asyncio.wait_for(
                collect_logs(_SESSION.vm_marks), SESSIONFINISH_CLEANUP_TIMEOUT_S
            )
        )
    except Exception as e:  # pylint: disable=broad-exception-caught
        log.warning("Post-test log collection failed/timed out: %s", e)


@pytest.fixture(autouse=True)
def setup_logger(tmp_path, request):
    file_handler = None
    if os.environ.get("NATLAB_SAVE_LOGS"):
        log_dir = get_current_test_log_path()
        os.makedirs(log_dir, exist_ok=True)
        log_file = os.path.join(log_dir, "debug.log")

        file_handler = logging.FileHandler(log_file, mode="w")
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s,%(msecs)03d | %(levelname)s %(message)s")
        )
        log.addHandler(file_handler)

        _SESSION.current_test_log_file = file_handler
    try:
        yield
    finally:
        pass
