import asyncio
import copy
import pytest
from contextlib import AsyncExitStack
from pathlib import Path
from tests.config import (
    DNS_SERVER_1_IP,
    NLX_SERVER,
    PHOTO_ALBUM_IP,
    STUN_SERVER,
    WG_SERVER,
    WG_SERVER_2,
)
from tests.helpers import setup_connections
from tests.nordvpnlite import (
    Config,
    NordVpnLite,
    ConfigPresetName,
    CONFIG_PRESETS,
    InterfaceConfig,
    NordVpnLiteConfig,
    VPNConfig,
    VPNServer,
    Paths,
)
from tests.test_pq import inspect_preshared_key
from tests.utils import stun
from tests.utils.connection import ConnectionTag
from tests.utils.connection_util import new_connection_by_tag
from tests.utils.dns import query_dns
from tests.utils.logger import log
from tests.utils.ping import ping
from tests.utils.process.process import ProcessExecError
from tests.utils.tcpdump import TcpDump, TcpDumpStdout


@pytest.mark.parametrize(
    "no_detach",
    [True, False],
    ids=["no_detach", "detach"],
)
async def test_nordvpnlite_start(no_detach) -> None:
    async with AsyncExitStack() as exit_stack:
        nordvpnlite = await NordVpnLite.new(
            exit_stack,
            config_data=CONFIG_PRESETS[ConfigPresetName.MANUAL],
            no_detach=no_detach,
        )

        await nordvpnlite.quit()

        async with nordvpnlite.start() as nordvpnlite_client:
            assert await nordvpnlite_client.is_alive()

        await nordvpnlite.quit()


async def test_nordvpnlite_logs() -> None:
    async with AsyncExitStack() as exit_stack:
        connection = (
            await setup_connections(exit_stack, [ConnectionTag.DOCKER_CONE_CLIENT_1])
        )[0].connection

        nordvpnlite = await NordVpnLite.new(
            exit_stack,
            config_data=CONFIG_PRESETS[ConfigPresetName.DEFAULT],
            connection=connection,
        )
        async with nordvpnlite.start():
            await nordvpnlite.wait_for_telio_running_status()

        expected_log_contents = {
            str(nordvpnlite.config.paths.daemon_log): "task started",
            str(nordvpnlite.config.paths.lib_log): "telio::device",
        }

        # Check if log files exist and are not empty
        done = False
        while not done:
            try:
                for path, expected_string in expected_log_contents.items():
                    await connection.create_process(["test", "-s", path]).execute()
                    await connection.create_process(
                        ["grep", "-q", expected_string, path]
                    ).execute()
                    done = True
            except ProcessExecError:
                await asyncio.sleep(1)


@pytest.mark.parametrize("is_relative", [False, True], ids=["absolute", "relative"])
async def test_nordvpnlite_creates_missing_log_directory(is_relative: bool) -> None:
    """NordVPN Lite creates the configured log file's missing parent directory"""
    async with AsyncExitStack() as exit_stack:
        connection = (
            await setup_connections(exit_stack, [ConnectionTag.DOCKER_CONE_CLIENT_1])
        )[0].connection

        test_dir_name = Path("nordvpnlite-natlab/missing-log-directory")
        log_file = "nordvpnlite_natlab.log"

        if is_relative:
            proc = await connection.create_process(["pwd"]).execute()
            expected_log_dir = Path(proc.get_stdout().strip()) / test_dir_name
        else:
            test_dir_name = Path("/tmp") / test_dir_name
            expected_log_dir = test_dir_name

        log_file_path = str(test_dir_name / log_file)

        # Make sure that the parent directory of the logfile doesn't exist
        await connection.create_process(["rm", "-rf", str(expected_log_dir)]).execute()
        await connection.create_process(
            ["test", "!", "-e", str(expected_log_dir)]
        ).execute()

        config_data = copy.deepcopy(CONFIG_PRESETS[ConfigPresetName.DEFAULT])
        config_data.log_file_path = log_file_path
        config = Config(
            config_data,
            paths=Paths(log_dir=expected_log_dir),
        )
        nordvpnlite = NordVpnLite(connection, exit_stack, config)
        await nordvpnlite.request_credentials_from_core()

        async with nordvpnlite.start():
            await nordvpnlite.wait_for_telio_running_status()

            expected_log_path = expected_log_dir / log_file
            # Verify that the log file exists
            await connection.create_process(
                ["test", "-s", str(expected_log_path)]
            ).execute()
            # Verify that the log file contains _something_, as proof that nordvpnlite is logging to it
            await connection.create_process(
                ["grep", "-q", "nordvpnlite::daemon", str(expected_log_path)]
            ).execute()


@pytest.mark.parametrize(
    "no_detach",
    [True, False],
    ids=["no_detach", "detach"],
)
async def test_nordvpnlite_log_file_permissions(no_detach: bool) -> None:
    """
    NordVPNLite log files should have permissions 640, both in daemon and no-detach modes

    Steps:
        1. Create log file with 666 permissions
        2. Start nordvpnlite
        3. Wait for nordvpnlite to be running
        4. Verify log files have permissions 640
        5. Restart nordpvnlite (and have it remove old log files)
        6. Wait for nordvpnlite to be running
        7. Verify log files have permissions 640
        8. Restart nordpvnlite (without removing old log files)
        9. Wait for nordvpnlite to be running
        10. Verify log files have permissions 640
    """

    async def assert_file_permissions(connection, file, expected):
        proc = await connection.create_process(["stat", "-c", '"%a"', file]).execute()
        stdout = proc.get_stdout()
        actual = stdout.replace('"', "")
        assert (
            actual == expected
        ), f"Wrong permissions for file {file}. Expected {expected}, got {actual}"

    async with AsyncExitStack() as exit_stack:
        connection = (
            await setup_connections(exit_stack, [ConnectionTag.DOCKER_CONE_CLIENT_1])
        )[0].connection

        config = copy.deepcopy(CONFIG_PRESETS[ConfigPresetName.DEFAULT])
        nordvpnlite = await NordVpnLite.new(
            exit_stack, config, connection=connection, no_detach=no_detach
        )
        await nordvpnlite.request_credentials_from_core()

        if no_detach:
            log_files = [
                str(nordvpnlite.config.paths.lib_log),
            ]
        else:
            log_files = [
                str(nordvpnlite.config.paths.daemon_log),
                str(nordvpnlite.config.paths.lib_log),
            ]

        for log_file in log_files:
            await connection.create_process(["rm", "-f", log_file]).execute()
            await connection.create_process(["touch", log_file]).execute()
            await connection.create_process(["chmod", "666", log_file]).execute()
            await assert_file_permissions(connection, log_file, "666")

        pre_remove_old_logs = False
        for _ in range(3):
            async with nordvpnlite.start(pre_remove_logs=pre_remove_old_logs):
                await nordvpnlite.wait_for_telio_running_status()

            for log_file in log_files:
                await assert_file_permissions(connection, log_file, "640")

            pre_remove_old_logs = not pre_remove_old_logs


@pytest.mark.parametrize(
    "config",
    [
        CONFIG_PRESETS[ConfigPresetName.MANUAL],
        CONFIG_PRESETS[ConfigPresetName.IPROUTE],
    ],
)
async def test_nordvpnlite_vpn_connection(config: NordVpnLiteConfig) -> None:
    async with AsyncExitStack() as exit_stack:
        nordvpnlite = await NordVpnLite.new(exit_stack, config)
        await nordvpnlite.request_credentials_from_core()

        async with nordvpnlite.start():
            log.debug("NordVPN Lite started, waiting for connected vpn state...")
            await nordvpnlite.wait_for_vpn_connected_state()

            if config.interface.config_provider == "manual":
                await exit_stack.enter_async_context(
                    nordvpnlite.setup_interface(vpn_routes=True)
                )

            await ping(nordvpnlite.connection, PHOTO_ALBUM_IP)
            ip = await stun.get(nordvpnlite.connection, STUN_SERVER)
            assert (
                ip == WG_SERVER["ipv4"]
            ), f"wrong public IP when connected to VPN {ip}"


@pytest.mark.parametrize(
    "killswitch",
    [False, True],
    ids=["killswitch-off", "killswitch-on"],
)
async def test_nordvpnlite_killswitch(
    killswitch: bool,
) -> None:
    async with AsyncExitStack() as exit_stack:
        config = copy.deepcopy(CONFIG_PRESETS[ConfigPresetName.DEFAULT])
        config.killswitch = killswitch
        config.vpn = VPNConfig(
            server=VPNServer(
                address="127.0.0.1", public_key=str(WG_SERVER["public_key"])
            )
        )
        nordvpnlite = await NordVpnLite.new(exit_stack, config)
        await nordvpnlite.request_credentials_from_core()

        async with TcpDump(
            nordvpnlite.connection,
            expressions=[
                f"(dst host {PHOTO_ALBUM_IP} and icmp) "
                f"or (dst host {DNS_SERVER_1_IP} and udp dst port 53)"
            ],
            interfaces=["eth0"],
            output_file=TcpDumpStdout(),
        ).run() as tcp_dump:

            async def check_markers_in_tcpdump(existing: int = 0) -> bool:
                markers = ("ICMP echo request", f"{DNS_SERVER_1_IP}.53:")
                for _ in range(10):
                    captured = tcp_dump.get_stdout()[existing:]
                    if all(marker in captured for marker in markers):
                        return True
                    await asyncio.sleep(0.5)
                return False

            await ping(nordvpnlite.connection, PHOTO_ALBUM_IP)
            await query_dns(
                nordvpnlite.connection, "google.com", dns_server=DNS_SERVER_1_IP
            )
            assert (
                await check_markers_in_tcpdump()
            ), "expected markers not found in tcpdump output"

            async with nordvpnlite.start():
                await nordvpnlite.wait_for_vpn_connecting_state()
                await asyncio.sleep(1)
                before = len(tcp_dump.get_stdout())

                if killswitch:
                    with pytest.raises(TimeoutError):
                        await ping(nordvpnlite.connection, PHOTO_ALBUM_IP, timeout=5)
                    with pytest.raises(ProcessExecError):
                        await query_dns(
                            nordvpnlite.connection,
                            "google.com",
                            dns_server=DNS_SERVER_1_IP,
                        )
                else:
                    await ping(nordvpnlite.connection, PHOTO_ALBUM_IP)
                    await query_dns(
                        nordvpnlite.connection,
                        "google.com",
                        dns_server=DNS_SERVER_1_IP,
                    )

                if killswitch:
                    for _ in range(10):
                        captured = tcp_dump.get_stdout()[before:]
                        if captured:
                            assert False, "tcpdump output was not empty"
                        await asyncio.sleep(0.5)
                else:
                    assert await check_markers_in_tcpdump(
                        before
                    ), "expected markers not found in tcpdump output"

                nordvpnlite.config.config_data.vpn = VPNConfig(country="pl")
                await nordvpnlite.save_config()
                await nordvpnlite.reload()
                await nordvpnlite.wait_for_vpn_connected_state()

                await ping(nordvpnlite.connection, PHOTO_ALBUM_IP)
                ip = await stun.get(nordvpnlite.connection, STUN_SERVER)
                assert (
                    ip == WG_SERVER["ipv4"]
                ), f"wrong public IP when connected to VPN {ip}"


@pytest.mark.parametrize(
    "country_config",
    [
        (NordVpnLiteConfig(vpn=VPNConfig(country="pl"))),
        (NordVpnLiteConfig(vpn=VPNConfig(country="de"))),
        (NordVpnLiteConfig()),
    ],
)
async def test_nordvpnlite_vpn_country_connection(
    country_config: NordVpnLiteConfig,
) -> None:
    async with AsyncExitStack() as exit_stack:
        nordvpnlite = await NordVpnLite.new(exit_stack, country_config)
        await nordvpnlite.request_credentials_from_core()

        async with nordvpnlite.start():
            log.debug("NordVPN Lite started, waiting for connected vpn state...")
            await nordvpnlite.wait_for_vpn_connected_state()

            await ping(nordvpnlite.connection, PHOTO_ALBUM_IP)
            ip = await stun.get(nordvpnlite.connection, STUN_SERVER)

            report = await nordvpnlite.get_status()

            if country_config.vpn is not None:
                expected_server_ip, expected_hostname = (
                    (WG_SERVER["ipv4"], "pl128.nordvpn.com")
                    if country_config.vpn.country == "pl"
                    else (WG_SERVER_2["ipv4"], "de1263.nordvpn.com")
                )

                assert (
                    ip == expected_server_ip
                ), f"wrong public IP when connected to VPN {ip}"
                assert expected_hostname in report, report
            else:
                assert ip in [
                    WG_SERVER["ipv4"],
                    WG_SERVER_2["ipv4"],
                ], f"wrong public IP when connected to VPN {ip}"
                assert any(
                    hostname in report
                    for hostname in ["pl128.nordvpn.com", "de1263.nordvpn.com"]
                ), report


async def test_nordvpnlite_reload_country_change() -> None:
    async with AsyncExitStack() as exit_stack:
        # Start connected to PL
        initial_config = NordVpnLiteConfig(vpn=VPNConfig(country="pl"))
        nordvpnlite = await NordVpnLite.new(exit_stack, initial_config)
        await nordvpnlite.request_credentials_from_core()

        async with nordvpnlite.start():
            # Verify initial PL connection
            log.debug("Waiting for initial PL VPN connection...")
            await nordvpnlite.wait_for_vpn_connected_state()

            ip = await stun.get(nordvpnlite.connection, STUN_SERVER)
            assert ip == WG_SERVER["ipv4"], f"Expected PL server IP, got {ip}"
            report = await nordvpnlite.get_status()
            assert "pl128.nordvpn.com" in report, report

            # Rewrite config on disk to DE and trigger reload
            log.debug("Updating config to DE and reloading...")
            nordvpnlite.config.config_data = NordVpnLiteConfig(
                vpn=VPNConfig(country="de")
            )
            await nordvpnlite.save_config()
            await nordvpnlite.reload()

            # Verify new DE connection
            log.debug("Waiting for DE VPN connection after reload...")
            await nordvpnlite.wait_for_vpn_connected_state()

            ip = await stun.get(nordvpnlite.connection, STUN_SERVER)
            assert (
                ip == WG_SERVER_2["ipv4"]
            ), f"Expected DE server IP after reload, got {ip}"
            report = await nordvpnlite.get_status()
            assert "de1263.nordvpn.com" in report, report


async def test_nordvpnlite_reload_no_config_change() -> None:
    """Reload without changing the config file should be a no-op (daemon keeps running)."""
    async with AsyncExitStack() as exit_stack:
        config = copy.deepcopy(CONFIG_PRESETS[ConfigPresetName.DEFAULT])
        nordvpnlite = await NordVpnLite.new(exit_stack, config_data=config)

        async with nordvpnlite.start():
            await nordvpnlite.wait_for_telio_running_status()

            # Trigger reload without modifying the config file on disk
            stdout, stderr = await nordvpnlite.execute_command(["reload"])
            assert (
                "Command executed successfully" in stdout
            ), f"Reload command failed: stdout={stdout!r}, stderr={stderr!r}"

            # Force filesystem sync to ensure logs are flushed to disk before checking
            await nordvpnlite.connection.create_process(["sync"]).execute()

            try:
                await nordvpnlite.connection.create_process(
                    [
                        "grep",
                        "-q",
                        "Config reloaded, restarting daemon",
                        str(nordvpnlite.config.paths.daemon_log),
                    ]
                ).execute()
                pytest.fail("Daemon restarted after reload with unchanged config")
            except ProcessExecError:
                pass  # Expected: restart message absent

            # Daemon must still be alive after the no-op reload
            assert (
                await nordvpnlite.is_alive()
            ), "Daemon is no longer alive after no-op reload"


@pytest.mark.parametrize(
    "config_path",
    [Path("/etc/nordvpnlite/config.json"), Path("/tmp/nordvpnlite/test/config.json")],
    ids=["default", "custom"],
)
async def test_nordvpnlite_config_created(
    config_path: Path, request: pytest.FixtureRequest
) -> None:
    async with AsyncExitStack() as exit_stack:
        connection = (
            await setup_connections(exit_stack, [ConnectionTag.DOCKER_CONE_CLIENT_1])
        )[0].connection

        nordvpnlite = await NordVpnLite.new(
            exit_stack,
            config_data=CONFIG_PRESETS[ConfigPresetName.DEFAULT],
            connection=connection,
        )

        await nordvpnlite.remove_config(config_path)
        assert not await nordvpnlite.config_exists(config_path)

        try:
            if request.node.callspec.id == "default":
                # Start nordvpnlite without a config-file parameter
                await nordvpnlite.execute_command(["start"])
            else:
                # Start nordvpnlite with a custom config-file parameter
                await nordvpnlite.execute_command(
                    ["start", "--config-file", str(config_path)]
                )
            pytest.fail("Start should not succeed with default config")
        except ProcessExecError as exc:
            assert str(config_path) in exc.stdout, "Config path not mentioned in stdout"
            assert "creating default config" in exc.stdout
            assert "InvalidConfigToken" in exc.stderr
            assert await nordvpnlite.config_exists(
                config_path
            ), "Default config was not created"
        finally:
            await nordvpnlite.remove_config(config_path)


@pytest.mark.nlx
@pytest.mark.parametrize(
    "config_provider",
    ["manual", "iproute"],
)
async def test_nordvpnlite_pq_vpn_connection(config_provider: str) -> None:
    """Verify that nordvpnlite connects to a PQ-capable VPN server using
    post-quantum handshake (mirrors the behaviour exercised by
    ``test_pq.TestPqVpnConnection`` for the libtelio client)."""
    config = NordVpnLiteConfig(
        vpn=VPNConfig(
            server=VPNServer(
                address=str(NLX_SERVER["ipv4"]),
                public_key=str(NLX_SERVER["public_key"]),
            )
        ),
        interface=InterfaceConfig(config_provider=config_provider),
        post_quantum=True,
    )

    async with AsyncExitStack() as exit_stack:
        nordvpnlite = await NordVpnLite.new(exit_stack, config)
        await nordvpnlite.request_credentials_from_core()

        async with nordvpnlite.start():
            log.debug("NordVPN Lite started, waiting for PQ VPN connected state...")
            await nordvpnlite.wait_for_vpn_connected_state()

            if config.interface.config_provider == "manual":
                await exit_stack.enter_async_context(
                    nordvpnlite.setup_interface(vpn_routes=True)
                )

            await ping(nordvpnlite.connection, PHOTO_ALBUM_IP)

            ip = await stun.get(nordvpnlite.connection, STUN_SERVER)
            assert (
                ip == NLX_SERVER["ipv4"]
            ), f"wrong public IP when connected to PQ VPN {ip}"

            # Confirm the PQ handshake actually took place by inspecting the
            # preshared-key slot on the NLX server side — a plain WireGuard
            # connection would leave it unset.
            async with new_connection_by_tag(ConnectionTag.VM_LINUX_NLX_1) as nlx_conn:
                await inspect_preshared_key(nlx_conn)


async def test_nordvpnlite_no_timeout() -> None:
    """
    NordVPNLite should not return an error if the daemon task loop is
    blocked

    Steps:
        1. Start nordvpnlite
        2. Wait for nordvpnlite to be running and for all previous
           commands to finish executing
        3. Run a command that blocks the daemon task loop without blocking the nordvpnlite CLI frontend
        4. Verify that nordvpnlite status doesn't throw an error
    """

    async with AsyncExitStack() as exit_stack:
        config = NordVpnLiteConfig(
            vpn=VPNConfig(
                server=VPNServer(
                    address="10.0.100.1", public_key=str(WG_SERVER["public_key"])
                )
            ),
            interface=InterfaceConfig(config_provider="manual"),
            dns=[DNS_SERVER_1_IP],
        )
        nordvpnlite = await NordVpnLite.new(
            exit_stack,
            config_data=config,
        )
        await nordvpnlite.request_credentials_from_core()
        async with nordvpnlite.start():
            await nordvpnlite.wait_for_vpn_connected_state()

            await nordvpnlite.block_nordvpnlite_task_loop()
            for _ in range(11):
                status = await asyncio.wait_for(nordvpnlite.get_status(), 1)
                assert (
                    status == "{}"
                ), "Task loop was expected to be blocked, and status command was not supposed to wait"
