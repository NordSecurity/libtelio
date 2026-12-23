"""Liveness of the VM clients' guests.

A guest that dies (a bugcheck, a hang) takes every later test using it down with it, each one
only after its own timeouts. These checks let the session stop at the first sign of it instead.
"""

import asyncio
from aiodocker import Docker
from aiodocker.exceptions import DockerError
from tests.config import LAN_ADDR_MAP
from tests.utils.connection import ConnectionTag
from tests.utils.connection.docker_connection import backing_container_id
from typing import Optional

VM_SSH_PORT = 22
VM_PROBE_TIMEOUT_S = 10


class VmDeadError(RuntimeError):
    """The guest of a VM client is gone: its dockur container exited, or its SSH port is unreachable."""


async def vm_dead_reason(tag: ConnectionTag) -> Optional[str]:
    """Why the guest of `tag` is dead, or None if it is alive.

    Alive means its dockur container is running and the guest accepts TCP connections on its
    SSH port. Only for VM tags (see `backing_container_id`); do not call while the container is
    deliberately paused.
    """
    name = backing_container_id(tag)
    try:
        async with Docker() as docker:
            container = await docker.containers.get(name)
            state = (await container.show())["State"]
    except DockerError as e:
        return f"container {name} is unavailable: {e}"
    if not state.get("Running"):
        return f"container {name} is not running (exit code {state.get('ExitCode')})"

    address = LAN_ADDR_MAP[tag]["primary"]
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(address, VM_SSH_PORT), VM_PROBE_TIMEOUT_S
        )
    except (OSError, asyncio.TimeoutError) as e:
        return f"{tag.name} guest does not accept connections on {address}:{VM_SSH_PORT}: {e!r}"
    writer.close()
    return None
