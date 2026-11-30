import random
from enum import Enum, auto
from tests.utils.logger import log
from typing import Set


class ConnectionTag(Enum):
    DOCKER_CONE_CLIENT_1 = auto()
    DOCKER_CONE_CLIENT_2 = auto()
    DOCKER_FULLCONE_CLIENT_1 = auto()
    DOCKER_FULLCONE_CLIENT_2 = auto()
    DOCKER_SYMMETRIC_CLIENT_1 = auto()
    DOCKER_SYMMETRIC_CLIENT_2 = auto()
    DOCKER_UPNP_CLIENT_1 = auto()
    DOCKER_UPNP_CLIENT_2 = auto()
    DOCKER_SHARED_CLIENT_1 = auto()
    DOCKER_OPEN_INTERNET_CLIENT_1 = auto()
    DOCKER_OPEN_INTERNET_CLIENT_2 = auto()
    DOCKER_OPEN_INTERNET_CLIENT_DUAL_STACK = auto()
    DOCKER_UDP_BLOCK_CLIENT_1 = auto()
    DOCKER_UDP_BLOCK_CLIENT_2 = auto()
    DOCKER_OPENWRT_CLIENT_1 = auto()
    DOCKER_OPENWRT_CLIENT_3 = auto()
    DOCKER_OPENWRT_DHCP_CLIENT_1 = auto()
    DOCKER_OPENWRT_DHCP_CLIENT_3 = auto()
    DOCKER_INTERNAL_SYMMETRIC_CLIENT = auto()
    VM_WINDOWS_1 = auto()
    VM_MAC = auto()
    VM_ANDROID_1 = auto()
    DOCKER_CONE_GW_1 = auto()
    DOCKER_CONE_GW_2 = auto()
    DOCKER_CONE_GW_3 = auto()
    VM_LINUX_FULLCONE_GW_1 = auto()
    VM_LINUX_FULLCONE_GW_2 = auto()
    DOCKER_SYMMETRIC_GW_1 = auto()
    DOCKER_SYMMETRIC_GW_2 = auto()
    DOCKER_UDP_BLOCK_GW_1 = auto()
    DOCKER_UDP_BLOCK_GW_2 = auto()
    DOCKER_UPNP_GW_1 = auto()
    DOCKER_UPNP_GW_2 = auto()
    DOCKER_OPENWRT_GW_1 = auto()
    DOCKER_OPENWRT_GW_3 = auto()
    VM_OPENWRT_GW_1 = auto()
    VM_OPENWRT_GW_3 = auto()
    DOCKER_VPN_1 = auto()
    DOCKER_VPN_2 = auto()
    VM_LINUX_NLX_1 = auto()
    DOCKER_INTERNAL_SYMMETRIC_GW = auto()
    DOCKER_DERP_1 = auto()
    DOCKER_DERP_2 = auto()
    DOCKER_DERP_3 = auto()
    DOCKER_DNS_SERVER_1 = auto()
    DOCKER_DNS_SERVER_2 = auto()
    DOCKER_PHOTO_ALBUM = auto()
    DOCKER_WINDOWS_GW_1 = auto()
    DOCKER_WINDOWS_GW_2 = auto()
    DOCKER_WINDOWS_VM_1 = auto()
    DOCKER_MAC_GW_1 = auto()
    DOCKER_MAC_GW_2 = auto()
    DOCKER_CORE_API_1 = auto()
    DOCKER_MQTT_BROKER_1 = auto()
    DOCKER_STUN_1 = auto()
    DOCKER_UDP_SERVER = auto()
    DOCKER_OPENWRT_CDN = auto()
    DOCKER_TP_LITE_DNS_SERVER = auto()
    DOCKER_PLAYWRIGHT_RUNNER_1 = auto()

    def __repr__(self):
        return f"{self.name}"


EPHEMERAL_SETUP_SET: Set[ConnectionTag] = set()


# the single vocabulary type, shared with natlab: framework code compares
# `connection.target_os == TargetOS.Mac`, and a second enum class of the same
# shape silently fails every such comparison
from natlab.connection import (  # noqa: E402  # isort: skip
    Connection as NatlabConnection,
    TargetOS,
)


class Connection(NatlabConnection):
    _tag: ConnectionTag

    def __init__(self, target_os: TargetOS, tag: ConnectionTag) -> None:
        super().__init__(target_os, tag.name)
        self._tag = tag

    @property
    def tag(self) -> ConnectionTag:
        return self._tag

    @tag.setter
    def tag(self, tag: ConnectionTag) -> None:
        assert tag
        self._tag = tag
        self._name = tag.name

    async def restore_ip_tables(self) -> None:
        pass

    async def clean_interface(self) -> None:
        pass


async def clear_ephemeral_setups_set():
    EPHEMERAL_SETUP_SET.clear()


async def setup_ephemeral_ports(connection: Connection):
    if connection.tag in EPHEMERAL_SETUP_SET:
        return

    async def on_output(output: str) -> None:
        log.debug("[%s]: %s", connection.tag, output)

    start_port = random.randint(15000, 55000)
    num_ports = random.randint(2000, 5000)

    if connection.tag is ConnectionTag.VM_WINDOWS_1:
        cmd = [
            "netsh",
            "int",
            "ipv4",
            "set",
            "dynamic",
            "tcp",
            f"start={start_port}",
            f"num={num_ports}",
        ]
    elif connection.tag is ConnectionTag.VM_MAC:
        cmd = [
            "sysctl",
            "-w",
            f"net.inet.ip.portrange.first={start_port}",
            f"net.inet.ip.portrange.last={start_port + num_ports}",
        ]
    elif (
        connection.tag.name.lower().startswith("docker")
        and "client" in connection.tag.name.lower()
    ):
        cmd = [
            "sysctl",
            "-w",
            f"net.ipv4.ip_local_port_range={start_port} {start_port + num_ports}",
        ]
    else:
        return

    await connection.create_process(cmd, quiet=True).execute(on_output, on_output)
    EPHEMERAL_SETUP_SET.add(connection.tag)
