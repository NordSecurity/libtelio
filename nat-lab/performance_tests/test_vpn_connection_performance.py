import json
import os
import pytest
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import asdict, dataclass
from tests import config
from tests.helpers import SetupParameters, setup_environment
from tests.helpers_vpn import connect_vpn, VpnConfig
from tests.utils.bindings import (
    default_features,
    FeatureFirewall,
    Features,
    TelioAdapterType,
)
from tests.utils.connection import Connection, ConnectionTag, TargetOS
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
# /proc comm prefix -> group; comm is truncated to 15 chars
THREAD_GROUPS = {
    "tokio-runtime-w": "tokio-runtime-worker",
    "libtelio-": "libtelio-*",
    "python": "python",
}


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


@dataclass
class CpuSample:
    perf_counters: dict[str, Optional[float]]
    total_cpu_ms: float
    thread_cpu_ms: dict[str, float]


class CpuCostMeter:
    """Measures CPU used by the libtelio process with perf stat and /proc (Linux docker only)."""

    def __init__(
        self,
        connection: Connection,
        pid: int,
        clk_tck: int,
        cpu_model: str,
        kernel: str,
    ) -> None:
        self.connection = connection
        self.pid = pid
        self.clk_tck = clk_tck
        self.cpu_model = cpu_model
        self.kernel = kernel
        self.sample: Optional[CpuSample] = None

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
            int(await run("getconf CLK_TCK")),
            (await run("grep -m1 'model name' /proc/cpuinfo"))
            .split(":", 1)[-1]
            .strip(),
            await run("uname -r"),
        )

    async def _cpu_ticks(
        self,
    ) -> tuple[int, dict[tuple[str, str], tuple[str, int]]]:
        """Process total (includes exited threads) and per-thread ticks keyed by (tid, starttime)."""
        # Threads may exit between the glob and the read
        proc = await self.connection.create_process(
            [
                "sh",
                "-c",
                f"cat /proc/{self.pid}/stat; cat /proc/{self.pid}/task/*/stat 2>/dev/null || true",
            ],
            quiet=True,
        ).execute()
        total = 0
        threads = {}
        for idx, line in enumerate(proc.get_stdout().splitlines()):
            tid, rest = line.split(" (", 1)
            comm, fields = rest.rsplit(") ", 1)
            # fields start at stat field 3: utime, stime, cutime, cstime are fields 14-17,
            # starttime is field 22
            stat = fields.split()
            if idx == 0:
                total = sum(int(f) for f in stat[11:15])
            else:
                threads[(tid, stat[19])] = (comm, int(stat[11]) + int(stat[12]))
        return total, threads

    @asynccontextmanager
    async def measure(self, duration: int) -> AsyncIterator[None]:
        total_before, before = await self._cpu_ticks()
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
        total_after, after = await self._cpu_ticks()

        perf_counters: dict[str, Optional[float]] = dict.fromkeys(CPU_PERF_EVENTS)
        for line in perf.get_stderr().splitlines():
            fields = line.split(",")
            if len(fields) > 2 and fields[2] in perf_counters:
                try:
                    perf_counters[fields[2]] = float(fields[0])
                except ValueError:
                    pass  # <not supported> / <not counted>

        to_ms = 1000 / self.clk_tck
        total_cpu_ms = (total_after - total_before) * to_ms
        thread_cpu_ms = dict.fromkeys(THREAD_GROUPS.values(), 0.0)
        thread_cpu_ms["other"] = 0.0
        for key, (comm, ticks) in after.items():
            # A thread started during the transfer contributes all its ticks
            delta = ticks - before.get(key, (comm, 0))[1]
            if delta < 0:
                log.warning(
                    "Negative CPU delta for thread %s: before %s, after %s",
                    key,
                    before.get(key),
                    after[key],
                )
                continue
            group = next(
                (g for p, g in THREAD_GROUPS.items() if comm.startswith(p)), "other"
            )
            thread_cpu_ms[group] += delta * to_ms
        # Threads that exited during the transfer are only in the process total
        thread_cpu_ms["exited/unattributed"] = max(
            0.0, total_cpu_ms - sum(thread_cpu_ms.values())
        )

        self.sample = CpuSample(perf_counters, total_cpu_ms, thread_cpu_ms)

    def report(self, label: str, direction: str, gb: float) -> dict[str, Any]:
        assert self.sample is not None
        per_gb = {
            f"{name}/GB": None if value is None else value / gb
            for name, value in self.sample.perf_counters.items()
        }
        per_gb["cpu ms total/GB"] = self.sample.total_cpu_ms / gb
        per_gb.update(
            {
                f"cpu ms {group}/GB": ms / gb
                for group, ms in self.sample.thread_cpu_ms.items()
            }
        )
        log.info(
            "CPU cost (%s, %s, %.2f GB, %s, %s):\n  %s",
            label,
            direction,
            gb,
            self.cpu_model,
            self.kernel,
            "\n  ".join(
                f"{name} {'n/a' if value is None else f'{value:.3g}'}"
                for name, value in per_gb.items()
            ),
        )
        return {
            "gb": gb,
            "cpu_model": self.cpu_model,
            "kernel": self.kernel,
            **per_gb,
        }


def transferred_gb(speed: float, transmit_time: int, unit: ThroughputUnit) -> float:
    return speed * transmit_time / unit.convert_from_bps(8e9)


async def collect_upload_metrics(
    server_connection: Connection,
    client_connection: Connection,
    transmit_time: int = 20,
    output_unit: ThroughputUnit = ThroughputUnit.KILOBITS,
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
                log_level="WARNING",
            ),
            id="linux_neptun",
        ),
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_MAC,
                adapter_type_override=TelioAdapterType.NEP_TUN,
                is_meshnet=False,
                run_tcpdump=False,
                log_level="WARNING",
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
                log_level="WARNING",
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
                log_level="WARNING",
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
                log_level="WARNING",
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
                log_level="WARNING",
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

        assert setup_params.adapter_type_override is not None
        adapter_type = setup_params.adapter_type_override.name
        if setup_params.features.firewall is not None:
            adapter_type += "_enabled_libfirewall"

        # CPU counters are only collected on Linux docker clients, where perf is available
        cpu_meter = None
        if client_conn.target_os == TargetOS.Linux:
            cpu_meter = await CpuCostMeter.create(
                client_conn, await client_alpha.get_pid()
            )

        # Collecting performance results with connected vpn
        transmit_time = 20
        output_unit = ThroughputUnit.MEGABITS
        cpu_metrics: dict[str, Any] = {}
        upload_metrics_vpn = await collect_upload_metrics(
            photo_album_connection,
            client_conn,
            transmit_time=transmit_time,
            output_unit=output_unit,
            cpu_meter=cpu_meter,
        )
        if cpu_meter:
            cpu_metrics["upload"] = cpu_meter.report(
                f"{client_conn.target_os.name}_{adapter_type}",
                "upload",
                transferred_gb(
                    upload_metrics_vpn.upload_speed, transmit_time, output_unit
                ),
            )
        download_metrics_vpn = await collect_download_metrics(
            photo_album_connection,
            client_conn,
            transmit_time=transmit_time,
            output_unit=output_unit,
            cpu_meter=cpu_meter,
        )
        if cpu_meter:
            cpu_metrics["download"] = cpu_meter.report(
                f"{client_conn.target_os.name}_{adapter_type}",
                "download",
                transferred_gb(
                    download_metrics_vpn.download_speed, transmit_time, output_unit
                ),
            )
        vpn_metrics = {
            **asdict(upload_metrics_vpn),
            **asdict(download_metrics_vpn),
        }
        performance_results["vpn_metrics"] = vpn_metrics
        performance_results["platform"] = client_conn.target_os.name
        performance_results["adapter_type"] = adapter_type
        # Kept out of baseline_metrics/vpn_metrics, which are uploaded to OpenSearch
        if cpu_metrics:
            performance_results["cpu_metrics"] = cpu_metrics
        log.info("Final results: %s", performance_results)

        # Saving performance results
        log_dir = get_current_test_log_path()
        os.makedirs(log_dir, exist_ok=True)
        results_path = os.path.join(log_dir, "performance_results.json")
        with open(results_path, "w", encoding="utf-8") as f:
            json.dump(performance_results, f, indent=4)
