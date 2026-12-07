import json
import os
import pytest
import re
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import asdict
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
from typing import Any, AsyncIterator, Optional

CPU_PERF_EVENTS = [
    "instructions:u",
    "instructions:k",
    "cycles",
    "task-clock",
    "context-switches",
    "cpu-migrations",
]
CPU_TEST_BITRATE_MBITS = 400  # below the lowest CI rate seen (~700 Mbit/s)
CPU_TEST_BITRATE = f"{CPU_TEST_BITRATE_MBITS}M"
CPU_TEST_TIME = 20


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

    def __init__(
        self, connection: Connection, pid: int, cpu_model: str, kernel: str
    ) -> None:
        self.connection = connection
        self.pid = pid
        self.cpu_model = cpu_model
        self.kernel = kernel
        self.perf_counters: dict[str, Optional[float]] = {}

    @classmethod
    async def create(cls, connection: Connection, pid: int) -> "CpuCostMeter":
        async def run(cmd: str) -> str:
            proc = await connection.create_process(
                ["sh", "-c", cmd], quiet=True
            ).execute()
            return proc.get_stdout().strip()

        return cls(
            connection,
            pid,
            (await run("grep -m1 'model name' /proc/cpuinfo"))
            .split(":", 1)[-1]
            .strip(),
            await run("uname -r"),
        )

    @asynccontextmanager
    async def measure(self, duration: int) -> AsyncIterator[None]:
        perf = self.connection.create_process(
            [
                "perf",
                "stat",
                "-x,",
                "-p",
                str(self.pid),
                "-e",
                ",".join(CPU_PERF_EVENTS),
                "--",
                "sleep",
                str(duration),
            ],
            quiet=True,
        )
        async with perf.run(privileged=True):
            yield
            await perf.is_done()
        perf_output = perf.get_stderr()
        log.info("perf stat raw output:\n%s", perf_output)

        # perf 6.1 with -x, omits the newline after events it prints a metric for,
        # so match value,unit,event triples in the whole output instead of per line
        pattern = re.compile(
            r"(<not counted>|<not supported>|\d+(?:\.\d+)?),[^,]*,("
            + "|".join(re.escape(e) for e in CPU_PERF_EVENTS)
            + r"),"
        )
        self.perf_counters = dict.fromkeys(CPU_PERF_EVENTS)
        for value, event in pattern.findall(perf_output):
            try:
                self.perf_counters[event] = float(value)
            except ValueError:
                log.warning("perf stat: %s %s", event, value)
        for event, count in self.perf_counters.items():
            if count is None:
                log.warning("perf stat: %s missing from output", event)

    def report(
        self, label: str, direction: str, bitrate: str, gb: float
    ) -> dict[str, Any]:
        per_gb = {
            f"{name}/GB": None if value is None else value / gb
            for name, value in self.perf_counters.items()
        }
        log.info(
            "CPU cost (%s, %s, %s, %.2f GB, %s, %s):\n  %s",
            label,
            direction,
            bitrate,
            gb,
            self.cpu_model,
            self.kernel,
            "\n  ".join(
                f"{name} {'n/a' if value is None else f'{value:.3g}'}"
                for name, value in per_gb.items()
            ),
        )
        return {
            "bitrate": bitrate,
            "gb": gb,
            "cpu_model": self.cpu_model,
            "kernel": self.kernel,
            **per_gb,
        }


def _report_cpu_cost(
    cpu_meter: CpuCostMeter,
    label: str,
    direction: str,
    speed: float,
    unit: ThroughputUnit,
) -> dict[str, Any]:
    speed_mbits = speed / unit.convert_from_bps(1_000_000)
    if speed_mbits < CPU_TEST_BITRATE_MBITS * 0.95:
        log.warning(
            "%s speed %.0f Mbit/s is more than 5%% below %s, CPU cost is not comparable",
            direction,
            speed_mbits,
            CPU_TEST_BITRATE,
        )
    gb = speed * CPU_TEST_TIME / unit.convert_from_bps(8e9)
    return cpu_meter.report(label, direction, CPU_TEST_BITRATE, gb)


async def collect_upload_metrics(
    server_connection: Connection,
    client_connection: Connection,
    transmit_time: int = 20,
    output_unit: ThroughputUnit = ThroughputUnit.KILOBITS,
    bitrate: str = "10G",
    cpu_meter: Optional[CpuCostMeter] = None,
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
    bitrate : str, optional
        Target bitrate passed to iperf3's `-b` flag (default: 10G).
    cpu_meter : CpuCostMeter, optional
        If set, measures libtelio CPU usage during the transfer.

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
        bitrate=bitrate,
    )
    async with server.run():
        await server.listening_started()
        async with AsyncExitStack() as stack:
            if cpu_meter:
                await stack.enter_async_context(cpu_meter.measure(transmit_time))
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
    bitrate: str = "10G",
    cpu_meter: Optional[CpuCostMeter] = None,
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
    bitrate : str, optional
        Target bitrate passed to iperf3's `-b` flag (default: 10G).
    cpu_meter : CpuCostMeter, optional
        If set, measures libtelio CPU usage during the transfer.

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
        bitrate=bitrate,
    )
    async with server.run():
        await server.listening_started()
        async with AsyncExitStack() as stack:
            if cpu_meter:
                await stack.enter_async_context(cpu_meter.measure(transmit_time))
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
    Measure libtelio CPU cost per GB with perf stat at a fixed iperf bitrate

    Steps:
        1. Setup environment and connect to vpn server
        2. Run upload and download at CPU_TEST_BITRATE while perf stat counts libtelio
        3. Print and save CPU cost per GB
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

        cpu_meter = await CpuCostMeter.create(client_conn, await client_alpha.get_pid())
        assert setup_params.adapter_type_override is not None
        label = (
            f"{client_conn.target_os.name}_{setup_params.adapter_type_override.name}"
        )
        output_unit = ThroughputUnit.MEGABITS

        cpu_results: dict[str, Any] = {}
        upload_metrics = await collect_upload_metrics(
            photo_album_connection,
            client_conn,
            transmit_time=CPU_TEST_TIME,
            output_unit=output_unit,
            bitrate=CPU_TEST_BITRATE,
            cpu_meter=cpu_meter,
        )
        cpu_results["upload"] = _report_cpu_cost(
            cpu_meter, label, "upload", upload_metrics.upload_speed, output_unit
        )
        download_metrics = await collect_download_metrics(
            photo_album_connection,
            client_conn,
            transmit_time=CPU_TEST_TIME,
            output_unit=output_unit,
            bitrate=CPU_TEST_BITRATE,
            cpu_meter=cpu_meter,
        )
        cpu_results["download"] = _report_cpu_cost(
            cpu_meter, label, "download", download_metrics.download_speed, output_unit
        )

        # Not performance_results.json: the OpenSearch uploader reads it from every test dir
        log_dir = get_current_test_log_path()
        os.makedirs(log_dir, exist_ok=True)
        results_path = os.path.join(log_dir, "cpu_results.json")
        with open(results_path, "w", encoding="utf-8") as f:
            json.dump(cpu_results, f, indent=4)
