import json
import os
import pytest
import re
from contextlib import AsyncExitStack
from dataclasses import asdict
from itertools import product
from statistics import median
from tests import config
from tests.helpers import SetupParameters, setup_environment
from tests.helpers_vpn import connect_vpn, VpnConfig
from tests.utils.bindings import (
    default_features,
    FeatureFirewall,
    Features,
    TelioAdapterType,
)
from tests.utils.connection import Connection, ConnectionTag
from tests.utils.connection_util import new_connection_raw
from tests.utils.iperf3 import (
    IperfServer,
    IperfClient,
    Protocol,
    UploadMetrics,
    DownloadMetrics,
    ThroughputUnit,
)
from tests.utils.logger import log
from tests.utils.router import IPStack
from tests.utils.testing import get_current_test_log_path
from typing import Any, Optional

CPU_PERF_EVENTS = [
    "instructions:u",
    "instructions:k",
    "cycles",
    "task-clock",
    "context-switches",
    "cpu-migrations",
]
# 400M is below the lowest CI rate seen (~700 Mbit/s), "0" is no limit in iperf3
CPU_TEST_BITRATES = {"400M": "400M", "unlimited": "0"}
CPU_TEST_RUNS = 3


def _features_with_firewall() -> Features:
    """Build default features with the firewall enabled."""
    features = default_features()
    features.firewall = FeatureFirewall(
        neptun_reset_conns=False,
        boringtun_reset_conns=False,
        exclude_private_ip_range=None,
        outgoing_blacklist=[],
    )
    return features


class CpuCostMeter:
    """Measures CPU used by the libtelio process with perf stat (Linux docker only)."""

    def __init__(self, connection: Connection, pid: int) -> None:
        self.connection = connection
        self.pid = pid

    async def runner_info(self) -> dict[str, str]:
        async def run(cmd: str) -> str:
            proc = await self.connection.create_process(
                ["sh", "-c", cmd], quiet=True
            ).execute()
            return proc.get_stdout().strip()

        cpu_model = await run("grep -m1 'model name' /proc/cpuinfo")
        return {
            "cpu_model": cpu_model.split(":", 1)[-1].strip(),
            "kernel": await run("uname -r"),
        }

    async def _transfer_1gb(
        self, direction: str, bitrate: str, perf_cmd: list[str]
    ) -> tuple[float, float, str]:
        """Returns transferred GB, duration in seconds and stderr."""
        process = await self.connection.create_process(
            perf_cmd
            + ["iperf3", "-c", config.PHOTO_ALBUM_IP, "-n", "1000000000"]
            + ["-l", "128K", "-b", bitrate, "--json"]
            + (["-R"] if direction == "download" else []),
            quiet=True,
        ).execute(privileged=True)
        received = json.loads(process.get_stdout())["end"]["sum_received"]
        return received["bytes"] / 1e9, received["seconds"], process.get_stderr()

    async def samples_per_gb(self, direction: str, bitrate: str) -> Optional[float]:
        """Transfer 1 GB and count samples as in the flame graph tests."""
        # Separate from perf stat, because sampling adds instructions to the process
        perf_cmd = ["perf", "record", "-F", "999", "-e", "cpu-clock"]
        perf_cmd += ["-p", str(self.pid), "-o", "/tmp/perf_cpu_cost.data", "--"]
        gb, _, perf_output = await self._transfer_1gb(direction, bitrate, perf_cmd)
        log.info("perf record raw output:\n%s", perf_output)
        match = re.search(r"\((\d+) samples\)", perf_output)
        return int(match.group(1)) / gb if match else None

    async def cost_per_gb(
        self, direction: str, bitrate: str
    ) -> dict[str, Optional[float]]:
        """Transfer 1 GB under perf stat, None means perf did not count the event."""
        # With both -p and a command, perf counts the pid while the command runs
        perf_cmd = ["perf", "stat", "-x,", "-p", str(self.pid)]
        perf_cmd += ["-e", ",".join(CPU_PERF_EVENTS), "--"]
        gb, seconds, perf_output = await self._transfer_1gb(
            direction, bitrate, perf_cmd
        )
        log.info("perf stat raw output:\n%s", perf_output)

        speed_mbits = gb * 8000 / seconds
        if bitrate == "400M" and speed_mbits < 400 * 0.95:
            log.warning(
                "%s speed %.0f Mbit/s is more than 5%% below %s, CPU cost is not comparable",
                direction,
                speed_mbits,
                bitrate,
            )

        # perf 6.1 with -x, omits the newline after events it prints a metric for,
        # so match value,unit,event triples in the whole output instead of per line
        pattern = re.compile(
            r"(\d+(?:\.\d+)?),[^,]*,("
            + "|".join(re.escape(e) for e in CPU_PERF_EVENTS)
            + r"),"
        )
        counters = {
            event: float(value) for value, event in pattern.findall(perf_output)
        }
        costs = {
            f"{event}/GB": counters[event] / gb if event in counters else None
            for event in CPU_PERF_EVENTS
        }
        return {**costs, "seconds/GB": seconds / gb}


async def collect_upload_metrics(
    server_connection: Connection,
    client_connection: Connection,
    transmit_time: int = 20,
    output_unit: ThroughputUnit = ThroughputUnit.KILOBITS,
) -> UploadMetrics:
    """
    This function starts an iperf3 TCP server on `server_connection`,
    then starts an iperf3 TCP client on `client_connection` which sends
    traffic to the configured PHOTO_ALBUM_IP server for a specified
    duration. After the test completes, the function parses the iperf3
    JSON results and extracts:

        - Upload speed (in the chosen unit, e.g. Kbits/Mbits/Gbits)
        - Number of TCP retransmissions
        - RTT statistics: min, max, mean (in milliseconds)

    Parameters
    ----------
    server_connection : Connection
        The connection object used to start the iperf3 server process.
    client_connection : Connection
        The connection object used to start the iperf3 client process.
    transmit_time : int, optional
        Duration of the iperf3 test, in seconds (default: 20).
    output_unit : ThroughputUnit, optional
        Unit for throughput values passed to iperf3's `-f` flag.

    Returns
    -------
    UploadMetrics
        containing:
            upload_speed : float
                Upload speed in the chosen unit (e.g., Mbits/sec).
            retransmits : int
                Number of TCP retransmissions reported by iperf3 JSON.
            min_rtt : float
                Minimum RTT in milliseconds.
            max_rtt : float
                Maximum RTT in milliseconds.
            mean_rtt : float
                Mean RTT in milliseconds.
            transmitted_packets: int
                Number of transmitted packets.

    Raises
    ------
    AssertionError
        If iperf3 output cannot be parsed.
    Exception
        If JSON parsing is attempted without JSON output enabled.
    """
    server = IperfServer(
        connection=server_connection,
        log_prefix="server",
        verbose=True,
        protocol=Protocol.Tcp,
    )
    client = IperfClient(
        server_ip=config.PHOTO_ALBUM_IP,
        connection=client_connection,
        log_prefix="client",
        transmit_time=transmit_time,
        buf_length="128K",
        verbose=True,
        protocol=Protocol.Tcp,
        output_unit=output_unit,
        json_output=True,
    )
    async with server.run():
        await server.listening_started()
        async with client.run():
            await client.done()

    upload_speed = client.get_speed()
    log.info("Upload Speed: %s %s/sec", upload_speed, output_unit.unit_string())
    retransmits = client.get_retransmits()
    log.info("Retransmits: %s", retransmits)
    min_rtt, max_rtt, mean_rtt = client.get_rtt_stats()
    log.info("RTT: %s, %s, %s", min_rtt, max_rtt, mean_rtt)
    transmitted_packets = client.get_transmitted_packets()
    log.info("Transmitted Packets: %s", transmitted_packets)
    return UploadMetrics(
        upload_speed=upload_speed,
        retransmits=retransmits,
        min_rtt=min_rtt,
        max_rtt=max_rtt,
        mean_rtt=mean_rtt,
        transmitted_packets=transmitted_packets,
    )


async def collect_download_metrics(
    server_connection: Connection,
    client_connection: Connection,
    transmit_time: int = 20,
    output_unit: ThroughputUnit = ThroughputUnit.KILOBITS,
) -> DownloadMetrics:
    """
    This function starts an iperf3 TCP server, then starts an iperf3
    TCP client in reverse mode (`-R`) so that the server sends data
    to the client. After the test completes, the function parses the
    iperf3 JSON results and extracts the download speed.

    Parameters
    ----------
    server_connection : Connection
        The connection object used to start the iperf3 server process.
    client_connection : Connection
        The connection object used to start the iperf3 client process.
    transmit_time : int, optional
        Duration of the iperf3 test, in seconds (default: 20).
    output_unit : ThroughputUnit, optional
        Unit for throughput values passed to iperf3's `-f` flag.

    Returns
    -------
    DownloadMetrics
        Download speed in the chosen unit (e.g., Mbits/sec).

    Raises
    ------
    AssertionError
        If iperf3 output cannot be parsed.
    Exception
        If JSON parsing is attempted without JSON output enabled.
    """
    server = IperfServer(
        connection=server_connection,
        log_prefix="server",
        verbose=True,
        protocol=Protocol.Tcp,
    )
    client = IperfClient(
        server_ip=config.PHOTO_ALBUM_IP,
        connection=client_connection,
        log_prefix="client",
        transmit_time=transmit_time,
        buf_length="128K",
        verbose=True,
        protocol=Protocol.Tcp,
        send=False,
        output_unit=output_unit,
        json_output=True,
    )
    async with server.run():
        await server.listening_started()
        async with client.run():
            await client.done()
    download_speed = client.get_speed()
    log.info("Download Speed: %s %s/sec", download_speed, output_unit.unit_string())
    return DownloadMetrics(download_speed=download_speed)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "setup_params",
    [
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.DOCKER_CONE_CLIENT_1,
                adapter_type_override=TelioAdapterType.NEP_TUN,
                is_meshnet=False,
                run_tcpdump=False,
            ),
            id="linux_neptun",
        ),
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_MAC,
                adapter_type_override=TelioAdapterType.NEP_TUN,
                is_meshnet=False,
                run_tcpdump=False,
            ),
            marks=pytest.mark.mac,
            id="mac_neptun",
        ),
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_MAC,
                adapter_type_override=TelioAdapterType.NEP_TUN,
                features=_features_with_firewall(),
                is_meshnet=False,
                run_tcpdump=False,
            ),
            marks=[pytest.mark.mac, pytest.mark.libfirewall],
            id="mac_neptun_enabled_libfirewall",
        ),
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_WINDOWS_1,
                adapter_type_override=TelioAdapterType.WINDOWS_NATIVE_TUN,
                is_meshnet=False,
                run_tcpdump=False,
            ),
            marks=pytest.mark.windows,
            id="windows_nt",
        ),
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_ANDROID_1,
                adapter_type_override=TelioAdapterType.NEP_TUN,
                is_meshnet=False,
                run_tcpdump=False,
                ip_stack=IPStack.IPv4,
            ),
            marks=pytest.mark.android,
            id="android_neptun",
        ),
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_ANDROID_1,
                adapter_type_override=TelioAdapterType.NEP_TUN,
                features=_features_with_firewall(),
                is_meshnet=False,
                run_tcpdump=False,
                ip_stack=IPStack.IPv4,
            ),
            marks=[pytest.mark.android, pytest.mark.libfirewall],
            id="android_neptun_enabled_libfirewall",
        ),
    ],
)
async def test_vpn_connection_performance(setup_params: SetupParameters) -> None:
    """
    Collect performance metrics of vpn connection with iperf

    Steps:
        1. Setup environment - create connections to nodes, create API client, mesh client
        2. Run speed tests without vpn connection  - collecting baseline results
        3. Connect to vpn server
        4. Run speed tests with vpn connection
        5. Save performance results
    """
    async with AsyncExitStack() as exit_stack:
        # Setup environment
        vpn_conf = VpnConfig(config.WG_SERVER, ConnectionTag.DOCKER_VPN_1, True)
        env = await exit_stack.enter_async_context(
            setup_environment(exit_stack, [setup_params])
        )

        alpha, *_ = env.nodes
        client_conn, *_ = [conn.connection for conn in env.connections]
        client_alpha, *_ = env.clients

        photo_album_connection = await exit_stack.enter_async_context(
            new_connection_raw(ConnectionTag.DOCKER_PHOTO_ALBUM)
        )

        # Collecting baseline results without vpn connection
        performance_results: dict[str, Any] = {}

        upload_metrics = await collect_upload_metrics(
            photo_album_connection, client_conn, output_unit=ThroughputUnit.MEGABITS
        )
        download_metrics = await collect_download_metrics(
            photo_album_connection, client_conn, output_unit=ThroughputUnit.MEGABITS
        )
        baseline_metrics = {
            **asdict(upload_metrics),
            **asdict(download_metrics),
        }
        performance_results["baseline_metrics"] = baseline_metrics

        # Connect to vpn server
        await env.api.prepare_vpn_servers()
        await connect_vpn(
            client_conn,
            None,
            client_alpha,
            alpha.ip_addresses[0],
            vpn_conf.server_conf,
        )

        # Collecting performance results with connected vpn
        upload_metrics_vpn = await collect_upload_metrics(
            photo_album_connection, client_conn, output_unit=ThroughputUnit.MEGABITS
        )
        download_metrics_vpn = await collect_download_metrics(
            photo_album_connection, client_conn, output_unit=ThroughputUnit.MEGABITS
        )
        vpn_metrics = {
            **asdict(upload_metrics_vpn),
            **asdict(download_metrics_vpn),
        }
        performance_results["vpn_metrics"] = vpn_metrics
        performance_results["platform"] = client_conn.target_os.name
        assert setup_params.adapter_type_override is not None
        adapter_type = setup_params.adapter_type_override.name
        if setup_params.features.firewall is not None:
            adapter_type += "_enabled_libfirewall"
        performance_results["adapter_type"] = adapter_type
        log.info("Final results: %s", performance_results)

        # Saving performance results
        log_dir = get_current_test_log_path()
        os.makedirs(log_dir, exist_ok=True)
        results_path = os.path.join(log_dir, "performance_results.json")
        with open(results_path, "w", encoding="utf-8") as f:
            json.dump(performance_results, f, indent=4)


@pytest.mark.asyncio
@pytest.mark.timeout(400)
@pytest.mark.parametrize(
    "setup_params",
    [
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.DOCKER_CONE_CLIENT_1,
                adapter_type_override=TelioAdapterType.NEP_TUN,
                is_meshnet=False,
                run_tcpdump=False,
                log_level="WARNING",
            ),
            id="linux_neptun",
        ),
    ],
)
async def test_vpn_connection_performance_cpu_cost(
    setup_params: SetupParameters,
) -> None:
    """
    Measure libtelio CPU cost per GB with perf stat, and time to transfer 1 GB

    Steps:
        1. Setup environment and connect to vpn server
        2. Upload and download 1 GB, at 400 Mbit/s and without a limit, while perf stat
           counts libtelio. Repeat CPU_TEST_RUNS times
        3. Repeat each transfer once more to count perf record samples
        4. Print and save the results, medians for step 2
    """
    async with AsyncExitStack() as exit_stack:
        vpn_conf = VpnConfig(config.WG_SERVER, ConnectionTag.DOCKER_VPN_1, True)
        env = await exit_stack.enter_async_context(
            setup_environment(exit_stack, [setup_params])
        )

        alpha, *_ = env.nodes
        client_conn, *_ = [conn.connection for conn in env.connections]
        client_alpha, *_ = env.clients

        photo_album_connection = await exit_stack.enter_async_context(
            new_connection_raw(ConnectionTag.DOCKER_PHOTO_ALBUM)
        )

        await env.api.prepare_vpn_servers()
        await connect_vpn(
            client_conn,
            None,
            client_alpha,
            alpha.ip_addresses[0],
            vpn_conf.server_conf,
        )

        cpu_meter = CpuCostMeter(client_conn, await client_alpha.get_pid())
        runner_info = await cpu_meter.runner_info()
        cpu_results: dict[str, Any] = {}
        server = IperfServer(photo_album_connection, "server", protocol=Protocol.Tcp)
        async with server.run():
            await server.listening_started()
            for direction, (label, bitrate) in product(
                ["upload", "download"], CPU_TEST_BITRATES.items()
            ):
                costs = [
                    await cpu_meter.cost_per_gb(direction, bitrate)
                    for _ in range(CPU_TEST_RUNS)
                ]
                results: dict[str, Any] = {**runner_info, "runs": CPU_TEST_RUNS}
                for name in costs[0]:
                    values = [cost[name] for cost in costs]
                    counted = [value for value in values if value is not None]
                    results[name] = (
                        median(counted) if len(counted) == len(values) else None
                    )
                results["samples/GB"] = await cpu_meter.samples_per_gb(
                    direction, bitrate
                )
                cpu_results[f"{direction}_{label}"] = results
        log.info("CPU cost per GB: %s", json.dumps(cpu_results, indent=4))

        # Not performance_results.json: the OpenSearch uploader reads it from every test dir
        log_dir = get_current_test_log_path()
        os.makedirs(log_dir, exist_ok=True)
        results_path = os.path.join(log_dir, "cpu_results.json")
        with open(results_path, "w", encoding="utf-8") as f:
            json.dump(cpu_results, f, indent=4)

        missing = [
            f"{transfer} {name}"
            for transfer, results in cpu_results.items()
            for name, value in results.items()
            if value is None
        ]
        assert not missing, f"perf did not count: {missing}"
