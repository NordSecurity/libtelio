"""TCP connection states on Windows, which has no conntrack: netstat.

Polling can miss states a connection only passes through, so the checks here are about where a
connection ends up: a teardown whose FINs and ACKs all got through ends in TimeWait or is gone,
one with a FIN or ACK dropped stays in FIN_WAIT_2 or LAST_ACK.
"""

import asyncio
from ipaddress import ip_address
from tests.utils.connection import Connection
from tests.utils.logger import log
from typing import List

POLL_INTERVAL_S = 0.5
# What a connection whose teardown completed can still be in
TORN_DOWN_STATES = {"TIME_WAIT", "CLOSED"}


async def tcp_states(
    connection: Connection, remote_ip: str, remote_port: int
) -> List[str]:
    """States of the TCP connections to `remote_ip`:`remote_port`, e.g. ESTABLISHED, LAST_ACK"""
    remote = ip_address(remote_ip)
    process = await connection.create_process(["netstat", "-an"], quiet=True).execute()
    states = []
    # e.g. "  TCP    100.64.0.2:50123     100.64.0.1:12345     ESTABLISHED", IPv6 as "[fd74::1]:80"
    for line in process.get_stdout().splitlines():
        fields = line.split()
        if len(fields) != 4 or fields[0] != "TCP":
            continue
        address, _, port = fields[2].rpartition(":")
        try:
            if ip_address(address.strip("[]").split("%")[0]) != remote:
                continue
        except ValueError:
            continue
        if port == str(remote_port):
            states.append(fields[3])
    return states


async def wait_for_tcp_state(
    connection: Connection,
    remote_ip: str,
    remote_port: int,
    state: str,
    timeout: float,
) -> None:
    """Waits until a TCP connection to `remote_ip`:`remote_port` is in `state`"""
    states: List[str] = []

    async def poll() -> None:
        nonlocal states
        while True:
            states = await tcp_states(connection, remote_ip, remote_port)
            if state in states:
                return
            await asyncio.sleep(POLL_INTERVAL_S)

    try:
        await asyncio.wait_for(poll(), timeout)
    except asyncio.TimeoutError as e:
        raise AssertionError(
            f"No TCP connection to {remote_ip}:{remote_port} reached {state} in {timeout}s,"
            f" states: {states}"
        ) from e


async def wait_for_tcp_teardown(
    connection: Connection,
    remote_ip: str,
    remote_port: int,
    timeout: float,
) -> None:
    """Waits until the TCP connections to `remote_ip`:`remote_port` are torn down: gone, or in
    TIME_WAIT. Fails with the states they are stuck in (e.g. LAST_ACK: the peer's last ACK was
    dropped, FIN_WAIT_2: its FIN was)."""
    states: List[str] = []

    async def poll() -> None:
        nonlocal states
        while True:
            states = await tcp_states(connection, remote_ip, remote_port)
            if set(states).issubset(TORN_DOWN_STATES):
                return
            await asyncio.sleep(POLL_INTERVAL_S)

    try:
        await asyncio.wait_for(poll(), timeout)
    except asyncio.TimeoutError as e:
        raise AssertionError(
            f"TCP connections to {remote_ip}:{remote_port} not torn down in {timeout}s,"
            f" stuck in: {states}"
        ) from e
    log.info(
        "TCP connections to %s:%s torn down (%s)",
        remote_ip,
        remote_port,
        states or "gone",
    )
