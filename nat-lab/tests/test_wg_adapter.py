import asyncio
import hashlib
import pytest
import uuid
from contextlib import AsyncExitStack
from Pyro5.errors import CommunicationError  # type: ignore
from tests.config import WINDOWS_NETWORK_ADAPTER_REGISTRY_KEY, UNIFFI_PATH_WINDOWS_VM
from tests.helpers import (
    SetupParameters,
    setup_api,
    setup_connections,
    setup_environment,
)
from tests.libtelio_client.client import Client
from tests.log_collector import save_logs
from tests.mesh_api import Node
from tests.timeouts import TEST_WG_ADAPTER_CLEANUP_TIMEOUT
from tests.utils.asyncio_util import run_async_context
from tests.utils.bindings import default_features, Features, TelioAdapterType
from tests.utils.connection import Connection, ConnectionTag
from tests.utils.connection_util import new_connection_by_tag
from tests.utils.logger import log
from tests.utils.process import ProcessExecError
from tests.utils.router import IPStack
from typing import List

WG_NT_DLL_NAME = "rustguard.dll"
WG_NT_DLL_HIDDEN_NAME = f"{WG_NT_DLL_NAME}.hidden"
WG_NT_DLL = f"{UNIFFI_PATH_WINDOWS_VM}{WG_NT_DLL_NAME}"
WG_NT_DLL_HIDDEN = f"{UNIFFI_PATH_WINDOWS_VM}{WG_NT_DLL_HIDDEN_NAME}"

ADAPTER_GUID_POOL_SIZE = 8
PRIMARY_GUID_SLOT = 0
ADAPTER_CREATION_RETRY_LOG = "Retrying in"
STALE_ADAPTER_CONFIG_REMOVED_LOG = "Removed stale adapter config"
ORPHANED_ADAPTER_REMOVED_LOG = "Removed orphaned WireGuard adapter"
KILL_LIBTELIO_REMOTE_CMD = ["taskkill", "/T", "/F", "/IM", "python.exe"]
FIRST_START_LOG_SUFFIX = "_first_start"

NET_CLASS_KEY = r"HKLM\SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}"
SWD_WIREGUARD_KEY = r"HKLM\SYSTEM\CurrentControlSet\Enum\SWD\RustGuard"

PROXY_READY_POLL_INTERVAL_S = 0.5
FIRST_ADAPTER_CREATION_ATTEMPT_TIMEOUT_S = 60
ORPHAN_GONE_TIMEOUT_S = 30
ORPHAN_GONE_POLL_INTERVAL_S = 1.0

QUERY_CMD = [
    "reg",
    "query",
    WINDOWS_NETWORK_ADAPTER_REGISTRY_KEY,
    "/s",
    "/f",
    "DeviceInstanceID",
]


@pytest.mark.windows
@pytest.mark.timeout(TEST_WG_ADAPTER_CLEANUP_TIMEOUT)
@pytest.mark.parametrize("iterations", [3])
@pytest.mark.parametrize("conn_tag", [ConnectionTag.VM_WINDOWS_1])
async def test_wg_adapter_cleanup_loop_clean_shutdown(
    conn_tag: ConnectionTag, iterations: int
):
    for i in range(iterations):
        log.info("Clean shutdown iteration %d", i)

        async with AsyncExitStack() as exit_stack:
            env = await exit_stack.enter_async_context(
                setup_environment(
                    exit_stack,
                    [
                        SetupParameters(
                            connection_tag=conn_tag,
                            adapter_type_override=TelioAdapterType.WINDOWS_NATIVE_TUN,
                        )
                    ],
                )
            )

            conn, *_ = [conn.connection for conn in env.connections]
            assert (
                "RustGuard" in (
                    await conn.create_process(QUERY_CMD).execute()
                ).get_stdout()
            )

        # After clean exit, verify adapter was properly cleaned up
        async with new_connection_by_tag(conn_tag) as conn:
            assert (
                "RustGuard" not in (
                    await conn.create_process(QUERY_CMD).execute()
                ).get_stdout()
            )


@pytest.mark.windows
@pytest.mark.timeout(TEST_WG_ADAPTER_CLEANUP_TIMEOUT)
@pytest.mark.parametrize("iterations", [3])
@pytest.mark.parametrize("conn_tag", [ConnectionTag.VM_WINDOWS_1])
async def test_wg_adapter_cleanup_loop_dirty_shutdown(
    conn_tag: ConnectionTag, iterations: int
):
    # libtelio only cleans up orphaned adapters on the GUIDs derived from its own
    # adapter name, so the killed run and the restart must share the same name
    adapter_name = f"wgnt_dirty_{uuid.uuid4().hex[:8]}"
    log.info("Using adapter name %s", adapter_name)

    async with AsyncExitStack() as exit_stack:
        _, (node,) = setup_api([(False, IPStack.IPv4)])
        conn_manager, *_ = await setup_connections(exit_stack, [conn_tag])
        conn = conn_manager.connection

        for i in range(iterations):
            log.info("Dirty shutdown iteration %d", i)

            # Run libtelio and kill it dirty so it would leave hanging wg-nt adapter
            client = new_wg_nt_client(
                conn, node, adapter_name, enable_guid_rotation=False
            )
            try:
                async with client.run():
                    assert await used_guid_slots(conn, adapter_name)
                    await conn.create_process(KILL_LIBTELIO_REMOTE_CMD).execute()
            except (CommunicationError, ConnectionRefusedError, ProcessExecError) as e:
                log.warning("Dirty shutdown iteration %d failed with %s", i, e)

            # Check if libtelio left hanging wg-nt adapter on one of our GUIDs
            orphan_slots = await used_guid_slots(conn, adapter_name)
            if not orphan_slots:
                log.info(
                    "No orphaned adapter found after dirty shutdown iteration %d", i
                )
                continue
            log.info("Orphaned adapter left on GUID slots %s", orphan_slots)
            await wait_until_orphaned(conn, adapter_name, orphan_slots)

            # Start libtelio with the same name and check it cleans up the orphaned adapter
            client = new_wg_nt_client(
                conn, node, adapter_name, enable_guid_rotation=False
            )
            async with client.run():
                assert PRIMARY_GUID_SLOT in await used_guid_slots(conn, adapter_name)
                assert ORPHANED_ADAPTER_REMOVED_LOG in await client.log.get()


def adapter_guid_for_slot(adapter_name: str, slot: int) -> str:
    hasher = hashlib.sha256(adapter_name.encode())
    if slot > PRIMARY_GUID_SLOT:
        hasher.update(slot.to_bytes(8, "little"))
    guid = uuid.UUID(bytes_le=hasher.digest()[:16])
    return f"{{{str(guid).upper()}}}"


def adapter_device_key(adapter_name: str, slot: int) -> str:
    return f"{SWD_WIREGUARD_KEY}\\{adapter_guid_for_slot(adapter_name, slot)}"


def adapter_instance_id(adapter_name: str, slot: int) -> str:
    return rf"SWD\RustGuard\{adapter_guid_for_slot(adapter_name, slot)}"


def adapter_netcfg_key(adapter_name: str, slot: int) -> str:
    return f"{NET_CLASS_KEY}\\{adapter_guid_for_slot(adapter_name, slot)}"


async def reg_key_exists(conn: Connection, key: str) -> bool:
    try:
        await conn.create_process(["reg", "query", key], quiet=True).execute()
    except ProcessExecError:
        return False
    return True


async def used_guid_slots(conn: Connection, adapter_name: str) -> List[int]:
    return [
        slot
        for slot in range(ADAPTER_GUID_POOL_SIZE)
        if await reg_key_exists(conn, adapter_device_key(adapter_name, slot))
    ]


async def device_present(conn: Connection, instance_id: str) -> bool:
    """Whether the device is in the device tree. Its registry key outlives it: a device that
    is gone (not present) still has its key, which is what makes it an orphan."""
    process = await conn.create_process(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            f"(Get-PnpDevice -InstanceId '{instance_id}' -ErrorAction SilentlyContinue).Present",
        ],
        quiet=True,
    ).execute()
    return process.get_stdout().strip() == "True"


async def wait_until_orphaned(
    conn: Connection, adapter_name: str, slots: List[int]
) -> None:
    """Waits until the devices a killed libtelio left on `slots` are gone from the device tree.

    A killed process's adapter stays present (and working) for a while after it dies. Telio's
    startup cleanup only removes adapters that are not present or have a problem, so a restart
    within that window takes the still-present adapter over instead of cleaning it up.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + ORPHAN_GONE_TIMEOUT_S
    for slot in slots:
        instance_id = adapter_instance_id(adapter_name, slot)
        while await device_present(conn, instance_id):
            if loop.time() > deadline:
                pytest.fail(
                    f"{instance_id} is still present {ORPHAN_GONE_TIMEOUT_S}s after its process was killed"
                )
            await asyncio.sleep(ORPHAN_GONE_POLL_INTERVAL_S)
        log.info("%s is no longer present, it is an orphan now", instance_id)


class HiddenWgNtDll:
    def __init__(self, conn: Connection) -> None:
        self._conn = conn
        self._hidden = False

    async def hide(self) -> None:
        log.info("Hiding %s as %s", WG_NT_DLL, WG_NT_DLL_HIDDEN_NAME)
        await self._conn.create_process(
            ["ren", WG_NT_DLL, WG_NT_DLL_HIDDEN_NAME]
        ).execute()
        self._hidden = True

    async def restore(self) -> None:
        if not self._hidden:
            return
        log.info("Restoring %s", WG_NT_DLL)
        await self._conn.create_process(
            ["ren", WG_NT_DLL_HIDDEN, WG_NT_DLL_NAME]
        ).execute()
        self._hidden = False


async def restore_dll_after_first_failed_attempt(
    client: Client, dll: HiddenWgNtDll
) -> None:
    async with asyncio.timeout(FIRST_ADAPTER_CREATION_ATTEMPT_TIMEOUT_S):
        while not client.is_proxy_ready():
            await asyncio.sleep(PROXY_READY_POLL_INTERVAL_S)
        log.info(
            "Libtelio proxy is ready, waiting for '%s' in telio log",
            ADAPTER_CREATION_RETRY_LOG,
        )
        await client.log.wait_for(ADAPTER_CREATION_RETRY_LOG)
    log.info("First adapter creation attempt failed as expected")
    await dll.restore()


def new_wg_nt_client(
    conn: Connection,
    node: Node,
    adapter_name: str,
    enable_guid_rotation: bool,
) -> Client:
    def wg_nt_features(enable_guid_rotation: bool) -> Features:
        features = default_features()
        features.wireguard.enable_wg_nt_guid_rotation = enable_guid_rotation
        return features

    client = Client(
        conn,
        node,
        TelioAdapterType.WINDOWS_NATIVE_TUN,
        telio_features=wg_nt_features(enable_guid_rotation),
    )
    client.get_router().set_interface_name(adapter_name)
    return client


def test_wg_adapter_guid_derivation_matches_libtelio() -> None:
    assert (
        adapter_guid_for_slot("NordLynx", PRIMARY_GUID_SLOT)
        == "{FC01FCD5-2B9D-2FD8-78D8-CB78B313E2B2}"
    )


@pytest.mark.windows
@pytest.mark.parametrize("conn_tag", [ConnectionTag.VM_WINDOWS_1])
async def test_wg_adapter_creation_retry(conn_tag: ConnectionTag) -> None:
    adapter_name = f"wgnt_retry_{uuid.uuid4().hex[:8]}"
    log.info("Using adapter name %s", adapter_name)
    for slot in range(ADAPTER_GUID_POOL_SIZE):
        log.info("GUID slot %d: %s", slot, adapter_guid_for_slot(adapter_name, slot))

    async with AsyncExitStack() as exit_stack:
        _, (node,) = setup_api([(False, IPStack.IPv4)])
        conn_manager, *_ = await setup_connections(exit_stack, [conn_tag])
        conn = conn_manager.connection

        dll = HiddenWgNtDll(conn)
        await dll.hide()
        exit_stack.push_async_callback(dll.restore)

        client = new_wg_nt_client(conn, node, adapter_name, enable_guid_rotation=True)
        restore_task = await exit_stack.enter_async_context(
            run_async_context(restore_dll_after_first_failed_attempt(client, dll))
        )
        log.info("Starting telio for the first time, with the dll hidden")
        used_slots: List[int] = []
        try:
            async with client.run():
                await restore_task
                log.info("Telio started, checking which GUID slot the adapter got")
                used_slots = await used_guid_slots(conn, adapter_name)
                log.info("GUID slots present in registry: %s", used_slots)
                log.info("Killing telio dirty, so the adapter is left behind")
                await conn.create_process(KILL_LIBTELIO_REMOTE_CMD).execute()
        except (CommunicationError, ConnectionRefusedError, ProcessExecError) as e:
            log.warning("Cleanup after killing libtelio failed with %s", e)

        log.info("Saving telio log of the first start before it gets overwritten")
        await save_logs(conn, name_suffix=FIRST_START_LOG_SUFFIX)

        assert len(used_slots) == 1, used_slots
        assert PRIMARY_GUID_SLOT not in used_slots
        (retry_slot,) = used_slots
        retry_device_key = adapter_device_key(adapter_name, retry_slot)
        retry_netcfg_key = adapter_netcfg_key(adapter_name, retry_slot)
        orphan_present = await reg_key_exists(conn, retry_device_key)
        leftover_present = await reg_key_exists(conn, retry_netcfg_key)
        log.info(
            "After the kill, GUID slot %d device present: %s, network config present: %s",
            retry_slot,
            orphan_present,
            leftover_present,
        )
        if not leftover_present:
            log.warning(
                "No network config left behind for GUID slot %d, cleanup has nothing to do",
                retry_slot,
            )

        log.info("Starting telio for the second time, with the dll restored")
        client = new_wg_nt_client(conn, node, adapter_name, enable_guid_rotation=True)
        async with client.run():
            log.info(
                "Telio started, checking that GUID slot %d was cleaned up", retry_slot
            )
            assert not await reg_key_exists(conn, retry_netcfg_key)
            used_slots = await used_guid_slots(conn, adapter_name)
            log.info("GUID slots present in registry: %s", used_slots)
            telio_log = await client.log.get()
            # After removing an orphan, creation starts on the GUID slot right after it
            expected_slot = (
                (retry_slot + 1) % ADAPTER_GUID_POOL_SIZE
                if ORPHANED_ADAPTER_REMOVED_LOG in telio_log
                else PRIMARY_GUID_SLOT
            )
            assert expected_slot in used_slots, (expected_slot, used_slots)
            assert retry_slot not in used_slots
            if orphan_present or leftover_present:
                assert (
                    ORPHANED_ADAPTER_REMOVED_LOG in telio_log
                    or STALE_ADAPTER_CONFIG_REMOVED_LOG in telio_log
                )
            log.info("Stopping telio")


@pytest.mark.windows
@pytest.mark.parametrize("conn_tag", [ConnectionTag.VM_WINDOWS_1])
async def test_wg_adapter_creation_retry_without_guid_rotation(
    conn_tag: ConnectionTag,
) -> None:
    """With rotation disabled every attempt must reuse the primary GUID.

    Retries and their backoff are independent of the feature flag, so the
    retry log line is still expected - only the GUID must not move.
    """
    adapter_name = f"wgnt_norotate_{uuid.uuid4().hex[:8]}"
    log.info("Using adapter name %s", adapter_name)

    async with AsyncExitStack() as exit_stack:
        _, (node,) = setup_api([(False, IPStack.IPv4)])
        conn_manager, *_ = await setup_connections(exit_stack, [conn_tag])
        conn = conn_manager.connection

        dll = HiddenWgNtDll(conn)
        await dll.hide()
        exit_stack.push_async_callback(dll.restore)

        client = new_wg_nt_client(conn, node, adapter_name, enable_guid_rotation=False)
        restore_task = await exit_stack.enter_async_context(
            run_async_context(restore_dll_after_first_failed_attempt(client, dll))
        )
        log.info("Starting telio with the dll hidden and GUID rotation disabled")
        async with client.run():
            await restore_task
            used_slots = await used_guid_slots(conn, adapter_name)
            log.info("GUID slots present in registry: %s", used_slots)
            assert used_slots == [PRIMARY_GUID_SLOT], used_slots
            assert ADAPTER_CREATION_RETRY_LOG in await client.log.get()
            log.info("Stopping telio")
