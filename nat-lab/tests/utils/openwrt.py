import asyncio
import asyncssh
import json
from collections.abc import Awaitable, Callable
from tests.utils.connection import Connection
from tests.utils.logger import log
from tests.utils.process import ProcessExecError

# Network reload probe
#
# A reload probe is a test-only ip rule staged in UCI without
# committing. nordvpnlite cleanup runs `uci commit network` followed by
# `/etc/init.d/network reload`. Polling for the rule
# proves both the commit and the reload happened and that netifd applied the
# new config.

RELOAD_PROBE_SECTION = "natlab_reload_probe"
# Source address for the probe rule.  192.0.2.1 is in TEST-NET-1 (RFC 5737),
# reserved for documentation — no real traffic uses it.
RELOAD_PROBE_SRC = "192.0.2.1"
# The string that appears in `ip rule show` output when the probe is active.
_PROBE_ACTIVE_MARKER = f"from {RELOAD_PROBE_SRC} lookup main"


def _probe_active_in(ip_rule_output: str) -> bool:
    return _PROBE_ACTIVE_MARKER in ip_rule_output


async def _ip_rule_show(connection: Connection) -> str:
    proc = await connection.create_process(["ip", "rule", "show"]).execute()
    return proc.get_stdout()


async def _wan_status(connection: Connection) -> str:
    proc = await connection.create_process(
        ["ubus", "call", "network.interface.wan", "status"],
        quiet=True,
    ).execute()
    return proc.get_stdout()


def _wan_up_in(status: str) -> bool:
    try:
        return json.loads(status).get("up") is True
    except (ValueError, AttributeError):
        return False


async def clear_reload_probe(connection: Connection) -> None:
    try:
        await connection.create_process(
            [
                "sh",
                "-c",
                # Drop a staged-but-uncommitted copy.
                f"uci -q revert network.{RELOAD_PROBE_SECTION}; "
                # Delete committed section if present and commit.
                f"uci -q delete network.{RELOAD_PROBE_SECTION} && uci commit network; "
                # Keep deleting the live kernel rule until it is gone.
                f"while ip rule del from {RELOAD_PROBE_SRC} lookup main 2>/dev/null; do :; done",
            ]
        ).execute()
    except ProcessExecError as exc:
        log.warning("clear_reload_probe: shell cleanup command failed: %s", exc)
        return

    try:
        if _probe_active_in(await _ip_rule_show(connection)):
            log.warning("clear_reload_probe: failed to clean reload probe")
        else:
            log.debug("clear_reload_probe: probe successfully removed")
    except ProcessExecError as exc:
        log.warning("clear_reload_probe: ip rule show failed: %s", exc)


async def stage_reload_probe(connection: Connection) -> None:
    try:
        rules = await _ip_rule_show(connection)
    except ProcessExecError as exc:
        raise AssertionError(
            "stage_reload_probe: cannot verify precondition — ip rule show failed"
        ) from exc
    if _probe_active_in(rules):
        raise AssertionError(
            f"stage_reload_probe: probe rule {_PROBE_ACTIVE_MARKER!r} is already "
            "active before staging — call clear_reload_probe first"
        )

    await connection.create_process(
        [
            "sh",
            "-c",
            f"uci set network.{RELOAD_PROBE_SECTION}=rule && "
            f"uci set network.{RELOAD_PROBE_SECTION}.src={RELOAD_PROBE_SRC}/32 && "
            f"uci set network.{RELOAD_PROBE_SECTION}.lookup=main",
        ]
    ).execute()

    log.debug(
        "Staged reload probe: UCI section %s, src %s/32 lookup main",
        RELOAD_PROBE_SECTION,
        RELOAD_PROBE_SRC,
    )


async def _poll_until(
    fetch: Callable[[], Awaitable[str]],
    predicate: Callable[[str], bool],
    deadline: float,
    timeout: float,
    timeout_label: str,
    output_label: str,
) -> None:
    loop = asyncio.get_running_loop()
    last_output: str = "<fetch timed out>"
    while loop.time() < deadline:
        try:
            remaining = max(0.0, deadline - loop.time())
            last_output = await asyncio.wait_for(fetch(), timeout=remaining)
            if predicate(last_output):
                return
        except asyncio.TimeoutError:
            # On Python 3.11+, asyncio.TimeoutError is the built-in TimeoutError,
            # so a timeout raised *inside* fetch() would also land here.
            # Only break when the outer deadline has truly expired.
            if loop.time() >= deadline:
                break
        except ProcessExecError as exc:
            last_output = f"<{output_label} failed: {exc!r}>"
        await asyncio.sleep(0.5)

    msg = (
        f"Network reload timed out after {timeout:.1f}s "
        f"waiting for {timeout_label}.\n"
        f"Last {output_label}:\n{last_output}"
    )
    log.error(msg)
    raise TimeoutError(msg)


async def wait_for_network_reload(
    connection: Connection, timeout: float = 60.0
) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout

    try:
        # Wait for the probe rule to appear (netifd applied the config).
        await _poll_until(
            fetch=lambda: _ip_rule_show(connection),
            predicate=_probe_active_in,
            deadline=deadline,
            timeout=timeout,
            timeout_label="probe rule",
            output_label="ip rule output",
        )

        log.debug("wait_for_network_reload: waiting for WAN to come up")

        # Wait for netifd to report WAN as up.
        await _poll_until(
            fetch=lambda: _wan_status(connection),
            predicate=_wan_up_in,
            deadline=deadline,
            timeout=timeout,
            timeout_label="WAN up",
            output_label="wan status",
        )

        log.info("Network has been reloaded and WAN is up")
    finally:
        # Remove the probe rule so the next test starts with clean state.
        await clear_reload_probe(connection)


async def wait_until_unreachable_after_reboot(connection: Connection, delay: int = 1):
    """Wait until the existing connection becomes unreachable after rebooting."""
    while True:
        try:
            await connection.create_process(["true"]).execute()
        except (
            asyncssh.misc.ConnectionLost,
            asyncssh.misc.ChannelOpenError,
            asyncssh.misc.DisconnectError,
            OSError,
            asyncio.TimeoutError,
        ):
            log.debug("VM became unreachable — reboot likely in progress.")
            return
        await asyncio.sleep(delay)


async def wait_for_router_dns(
    connection: Connection, host: str, attempts: int = 20, interval: float = 2.0
) -> None:
    """Wait until the OpenWrt router's dnsmasq can resolve `host`.

    After a WAN-down or reboot the router's resolver needs a moment to recover,
    so probe it with a light nslookup before issuing requests that depend on it.
    """
    for attempt in range(1, attempts + 1):
        try:
            await connection.create_process(["nslookup", host], quiet=True).execute()
            return
        except ProcessExecError:
            if attempt == attempts:
                raise
            log.warning(
                "[%s] router cannot resolve %s yet (attempt %d/%d), waiting...",
                connection.tag.name,
                host,
                attempt,
                attempts,
            )
            await asyncio.sleep(interval)


async def daemon_pid(connection: Connection) -> str:
    """PID of the procd-managed daemon, empty string when it is not running."""
    try:
        proc = await connection.create_process(
            ["pgrep", "-f", "nordvpnlite start --no-detach"]
        ).execute()
    except ProcessExecError:
        return ""

    pid = proc.get_stdout().strip()
    assert (
        len(pid.split()) <= 1
    ), f"expected a single daemon process, pgrep returned '{pid}'"
    return pid


async def wait_for_new_daemon_pid(connection: Connection, old_pid: str) -> str:
    """Wait until a new nordvpnlite daemon process replaces old_pid, returning new pid."""
    while True:
        pid = await daemon_pid(connection)
        if pid and pid != old_pid:
            return pid
        await asyncio.sleep(1)


async def is_autostart_enabled(connection: Connection) -> bool:
    try:
        await connection.create_process(
            ["/etc/init.d/nordvpnlite", "enabled"]
        ).execute()
        return True
    except ProcessExecError:
        return False
