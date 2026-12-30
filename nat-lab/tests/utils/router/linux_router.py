import secrets
from .router import IPProto, IPStack, Router, get_ip_address_type
from contextlib import asynccontextmanager
from tests import config
from tests.utils.connection import Connection
from tests.utils.logger import log
from tests.utils.process import ProcessExecError
from typing import AsyncGenerator, List

# An arbitrary routing table id. Must be unique on the system.
ROUTING_TABLE_ID = "73110"  # TELIO

# IPv4 networks routed through the tunnel via the VPN routing table. Shared so
# AndroidRouter (which adds its own server-subnet bypass) can't silently diverge.
VPN_TABLE_V4_NETWORKS = ["10.0.0.0/16", "100.64.0.1", "10.5.0.0/16"]

# An arbitrary fwmark value. Must be unique on the system. Also defined in tcli/src/cli.rs
FWMARK_VALUE = "11673110"  # LIBTELIO

# This value needs to be between `local` and `main` routing policy rules.
# Must be unique on the system.
# > ip rule
# 0:  from all lookup local
# 32766:  from all lookup main
# 32767:  from all lookup default
ROUTING_PRIORITY = "32111"


class AddressError(Exception):
    address: str

    def __init__(self, address) -> None:
        self.address = address


class AddressTypeError(AddressError):
    pass


class LinuxRouter(Router):
    _connection: Connection
    _interface_name: str

    def __init__(self, connection: Connection, ip_stack: IPStack):
        super().__init__(ip_stack)
        self._connection = connection
        self._interface_name = config.LINUX_INTERFACE_NAME

    def get_interface_name(self) -> str:
        return self._interface_name

    async def setup_interface(self, addresses: List[str]) -> None:
        for address in addresses:
            await self._connection.create_process(
                [
                    "ip",
                    ("-4" if self.check_ip_address(address) == IPProto.IPv4 else "-6"),
                    "addr",
                    "add",
                    address,
                    "dev",
                    self._interface_name,
                ],
                quiet=True,
            ).execute()

        await self.enable_interface()

    def set_interface_name(self, new_interface_name: str) -> None:
        self._interface_name = new_interface_name

    async def deconfigure_interface(self, addresses: List[str]) -> None:
        for address in addresses:
            await self._connection.create_process(
                [
                    "ip",
                    ("-4" if self.check_ip_address(address) == IPProto.IPv4 else "-6"),
                    "addr",
                    "del",
                    address,
                    "dev",
                    self._interface_name,
                ],
                quiet=True,
            ).execute()

        await self.disable_interface()

    async def enable_interface(self) -> None:
        await self._connection.create_process(
            ["ip", "link", "set", "up", "dev", self._interface_name],
            quiet=True,
        ).execute()

    async def disable_interface(self) -> None:
        await self._connection.create_process(
            ["ip", "link", "set", "down", "dev", self._interface_name],
            quiet=True,
        ).execute()

    async def create_meshnet_route(self):
        if self.ip_stack in [IPStack.IPv4, IPStack.IPv4v6]:
            await self._connection.create_process(
                [
                    "ip",
                    "-4",
                    "route",
                    "add",
                    "100.64.0.0/10",
                    "dev",
                    self._interface_name,
                ],
                quiet=True,
            ).execute()

        if self.ip_stack in [IPStack.IPv6, IPStack.IPv4v6]:
            await self._connection.create_process(
                [
                    "ip",
                    "-6",
                    "route",
                    "add",
                    config.LIBTELIO_IPV6_WG_SUBNET + "::/64",
                    "dev",
                    self._interface_name,
                ],
                quiet=True,
            ).execute()

    async def create_fake_ipv4_route(self, route: str) -> None:
        pass

    async def create_vpn_route(self):
        if self.ip_stack in [IPStack.IPv4, IPStack.IPv4v6]:
            for network in VPN_TABLE_V4_NETWORKS:
                try:
                    await self._connection.create_process(
                        [
                            "ip",
                            "route",
                            "add",
                            network,
                            "dev",
                            self._interface_name,
                            "table",
                            ROUTING_TABLE_ID,
                        ]
                    ).execute()
                except ProcessExecError as exception:
                    if exception.stderr.find("File exists") < 0:
                        raise exception
                    log.warning(exception.stderr)

            try:
                await self._connection.create_process(
                    [
                        "ip",
                        "rule",
                        "add",
                        "priority",
                        ROUTING_PRIORITY,
                        "not",
                        "from",
                        "all",
                        "fwmark",
                        FWMARK_VALUE,
                        "lookup",
                        ROUTING_TABLE_ID,
                    ]
                ).execute()
            except ProcessExecError as exception:
                if exception.stderr.find("File exists") < 0:
                    raise exception
                log.warning(exception.stderr)

        if self.ip_stack in [IPStack.IPv6, IPStack.IPv4v6]:
            for network in [
                config.LIBTELIO_IPV6_WAN_SUBNET
                + "::/"
                + config.LIBTELIO_IPV6_WAN_SUBNET_SZ,
                config.LIBTELIO_IPV6_WG_SUBNET + "::1",
            ]:
                try:
                    await self._connection.create_process(
                        [
                            "ip",
                            "-6",
                            "route",
                            "add",
                            network,
                            "dev",
                            self._interface_name,
                            "table",
                            ROUTING_TABLE_ID,
                        ]
                    ).execute()
                except ProcessExecError as exception:
                    if exception.stderr.find("File exists") < 0:
                        raise exception
                    log.warning(exception.stderr)

            try:
                await self._connection.create_process(
                    [
                        "ip",
                        "-6",
                        "rule",
                        "add",
                        "priority",
                        ROUTING_PRIORITY,
                        "not",
                        "from",
                        "all",
                        "fwmark",
                        FWMARK_VALUE,
                        "lookup",
                        ROUTING_TABLE_ID,
                    ]
                ).execute()
            except ProcessExecError as exception:
                if exception.stderr.find("File exists") < 0:
                    raise exception
                log.warning(exception.stderr)

    async def delete_interface(self, name=None) -> None:
        try:
            if not name:
                name = self._interface_name
            await self._connection.create_process(
                ["ip", "link", "delete", name],
                quiet=True,
            ).execute()
        except ProcessExecError as exception:
            if exception.stderr.find("Cannot find device") < 0:
                raise exception
            log.warning(exception.stderr)

    async def delete_vpn_route(self):
        if self.ip_stack in [IPStack.IPv4, IPStack.IPv4v6]:
            try:
                await self._connection.create_process(
                    ["ip", "rule", "del", "priority", ROUTING_PRIORITY],
                    quiet=True,
                ).execute()
            except ProcessExecError as exception:
                if (
                    exception.stderr.find(
                        "RTNETLINK answers: No such file or directory"
                    )
                    < 0
                ):
                    raise exception
                log.warning(exception.stderr)

        if self.ip_stack in [IPStack.IPv6, IPStack.IPv4v6]:
            try:
                await self._connection.create_process(
                    ["ip", "-6", "rule", "del", "priority", ROUTING_PRIORITY],
                    quiet=True,
                ).execute()
            except ProcessExecError as exception:
                if (
                    exception.stderr.find(
                        "RTNETLINK answers: No such file or directory"
                    )
                    < 0
                ):
                    raise exception
                log.warning(exception.stderr)

    async def create_exit_node_route(self) -> None:
        if self.ip_stack in [IPStack.IPv4, IPStack.IPv4v6]:
            await self._connection.create_process(
                [
                    "iptables",
                    "--wait",  # Wait for xtables lock
                    "--table",
                    "nat",
                    "--append",
                    "POSTROUTING",
                    "--source",
                    "100.64.0.0/10",
                    "!",
                    "--out-interface",
                    self._interface_name,
                    "--jump",
                    "MASQUERADE",
                ],
                quiet=True,
            ).execute()

        if self.ip_stack in [IPStack.IPv6, IPStack.IPv4v6]:
            await self._connection.create_process(
                [
                    "ip6tables",
                    "--wait",  # Wait for xtables lock
                    "--table",
                    "nat",
                    "--append",
                    "POSTROUTING",
                    "--source",
                    config.LIBTELIO_IPV6_WG_SUBNET + "::/64",
                    "!",
                    "--out-interface",
                    self._interface_name,
                    "--jump",
                    "MASQUERADE",
                ],
                quiet=True,
            ).execute()

    async def delete_exit_node_route(self) -> None:
        if self.ip_stack in [IPStack.IPv4, IPStack.IPv4v6]:
            try:
                await self._connection.create_process(
                    [
                        "iptables",
                        "--wait",  # Wait for xtables lock
                        "--table",
                        "nat",
                        "--delete",
                        "POSTROUTING",
                        "--source",
                        "100.64.0.0/10",
                        "!",
                        "--out-interface",
                        self._interface_name,
                        "--jump",
                        "MASQUERADE",
                    ],
                    quiet=True,
                ).execute()
            except ProcessExecError as exception:
                if exception.stderr.find("No chain/target/match by that name") < 0:
                    raise exception
                log.warning(exception.stderr)

        if self.ip_stack in [IPStack.IPv6, IPStack.IPv4v6]:
            try:
                await self._connection.create_process(
                    [
                        "ip6tables",
                        "--wait",  # Wait for xtables lock
                        "--table",
                        "nat",
                        "--delete",
                        "POSTROUTING",
                        "--source",
                        config.LIBTELIO_IPV6_WG_SUBNET + "::/64",
                        "!",
                        "--out-interface",
                        self._interface_name,
                        "--jump",
                        "MASQUERADE",
                    ],
                    quiet=True,
                ).execute()
            except ProcessExecError as exception:
                if (
                    exception.stderr.find(
                        "Bad rule (does a matching rule exist in that chain?)"
                    )
                    < 0
                ):
                    raise exception
                log.warning(exception.stderr)

    @asynccontextmanager
    async def disable_path(self, address: str) -> AsyncGenerator:
        addr_proto = get_ip_address_type(address)
        assert addr_proto, "Incorrect address passed to disable_path"

        iptables_string = ("ip" if addr_proto == IPProto.IPv4 else "ip6") + "tables"

        await self._connection.create_process(
            [
                iptables_string,
                "--wait",  # Wait for xtables lock
                "--table",
                "filter",
                "--append",
                "INPUT",
                "--source",
                address,
                "--jump",
                "DROP",
            ],
            quiet=True,
        ).execute()
        await self._connection.create_process(
            [
                iptables_string,
                "--wait",  # Wait for xtables lock
                "--table",
                "filter",
                "--append",
                "OUTPUT",
                "--destination",
                address,
                "--jump",
                "DROP",
            ],
            quiet=True,
        ).execute()

        try:
            yield
        finally:
            try:
                await self._connection.create_process(
                    [
                        iptables_string,
                        "--wait",  # Wait for xtables lock
                        "--table",
                        "filter",
                        "--delete",
                        "INPUT",
                        "--source",
                        address,
                        "--jump",
                        "DROP",
                    ],
                    quiet=True,
                ).execute()
            except ProcessExecError as e:
                if "matching rule" in e.stderr or "No chain" in e.stderr:
                    log.warning(
                        "disable_path cleanup: INPUT rule for %s already removed",
                        address,
                    )
                else:
                    raise
            try:
                await self._connection.create_process(
                    [
                        iptables_string,
                        "--wait",  # Wait for xtables lock
                        "--table",
                        "filter",
                        "--delete",
                        "OUTPUT",
                        "--destination",
                        address,
                        "--jump",
                        "DROP",
                    ],
                    quiet=True,
                ).execute()
            except ProcessExecError as e:
                if "matching rule" in e.stderr or "No chain" in e.stderr:
                    log.warning(
                        "disable_path cleanup: OUTPUT rule for %s already removed",
                        address,
                    )
                else:
                    raise

    @asynccontextmanager
    async def break_tcp_conn_to_host(self, address: str) -> AsyncGenerator:
        addr_proto = self.check_ip_address(address)

        if addr_proto is None:
            raise AddressTypeError(address)

        iptables_string = ("ip" if addr_proto == IPProto.IPv4 else "ip6") + "tables"

        await self._connection.create_process(
            [
                iptables_string,
                "--wait",  # Wait for xtables lock
                "--table",
                "filter",
                "--append",
                "OUTPUT",
                "--destination",
                address,
                "--protocol",
                "tcp",
                "--jump",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ],
            quiet=True,
        ).execute()

        try:
            yield
        finally:
            try:
                await self._connection.create_process(
                    [
                        iptables_string,
                        "--wait",  # Wait for xtables lock
                        "--table",
                        "filter",
                        "--delete",
                        "OUTPUT",
                        "--destination",
                        address,
                        "--protocol",
                        "tcp",
                        "--jump",
                        "REJECT",
                        "--reject-with",
                        "tcp-reset",
                    ],
                    quiet=True,
                ).execute()
            except ProcessExecError as e:
                if "matching rule" in e.stderr or "No chain" in e.stderr:
                    log.warning(
                        "break_tcp_conn_to_host cleanup: rule for %s already removed",
                        address,
                    )
                else:
                    raise

    @asynccontextmanager
    async def break_udp_conn_to_host(self, address: str) -> AsyncGenerator:
        addr_proto = self.check_ip_address(address)

        if addr_proto is None:
            return

        iptables_string = ("ip" if addr_proto == IPProto.IPv4 else "ip6") + "tables"

        await self._connection.create_process(
            [
                iptables_string,
                "--wait",  # Wait for xtables lock
                "--table",
                "filter",
                "--append",
                "OUTPUT",
                "--destination",
                address,
                "--protocol",
                "udp",
                "--jump",
                "REJECT",
                "--reject-with",
                "icmp-host-unreachable",
            ],
            quiet=True,
        ).execute()

        try:
            yield
        finally:
            try:
                await self._connection.create_process(
                    [
                        iptables_string,
                        "--wait",  # Wait for xtables lock
                        "--table",
                        "filter",
                        "--delete",
                        "OUTPUT",
                        "--destination",
                        address,
                        "--protocol",
                        "udp",
                        "--jump",
                        "REJECT",
                        "--reject-with",
                        "icmp-host-unreachable",
                    ],
                    quiet=True,
                ).execute()
            except ProcessExecError as e:
                if "matching rule" in e.stderr or "No chain" in e.stderr:
                    log.warning(
                        "break_udp_conn_to_host cleanup: rule for %s already removed",
                        address,
                    )
                else:
                    raise

    # This function blocks outgoing data for a specific port to simulate permission denied error for the socket bound to that port.
    # It was added for LLT-4980, to test a specific code path in proxy.rs
    @asynccontextmanager
    async def block_udp_port(self, port: int) -> AsyncGenerator:
        await self._connection.create_process(
            [
                "iptables",
                "--wait",  # Wait for xtables lock
                "--append",
                "OUTPUT",
                "--protocol",
                "udp",
                "--sport",
                str(port),
                "--jump",
                "DROP",
            ],
            quiet=True,
        ).execute()

        try:
            yield
        finally:
            try:
                await self._connection.create_process(
                    [
                        "iptables",
                        "--wait",  # Wait for xtables lock
                        "--delete",
                        "OUTPUT",
                        "--protocol",
                        "udp",
                        "--sport",
                        str(port),
                        "--jump",
                        "DROP",
                    ],
                    quiet=True,
                ).execute()
            except ProcessExecError as e:
                if "matching rule" in e.stderr or "No chain" in e.stderr:
                    log.warning(
                        "block_udp_port cleanup: rule for port %d already removed",
                        port,
                    )
                else:
                    raise

    @asynccontextmanager
    async def block_tcp_port(self, port: int) -> AsyncGenerator:
        await self._connection.create_process(
            [
                "iptables",
                "--wait",  # Wait for xtables lock
                "--append",
                "OUTPUT",
                "--protocol",
                "tcp",
                "--dport",
                str(port),
                "--jump",
                "DROP",
            ],
            quiet=True,
        ).execute()

        try:
            yield
        finally:
            try:
                await self._connection.create_process(
                    [
                        "iptables",
                        "--wait",  # Wait for xtables lock
                        "--delete",
                        "OUTPUT",
                        "--protocol",
                        "tcp",
                        "--dport",
                        str(port),
                        "--jump",
                        "DROP",
                    ],
                    quiet=True,
                ).execute()
            except ProcessExecError as e:
                if "matching rule" in e.stderr or "No chain" in e.stderr:
                    log.warning(
                        "block_tcp_port cleanup: rule for port %d already removed",
                        port,
                    )
                else:
                    raise

    @asynccontextmanager
    async def reset_upnpd(self) -> AsyncGenerator:
        await self._connection.create_process(
            ["killall", "-w", "upnpd"], quiet=True
        ).execute()
        await self._connection.create_process(["conntrack", "-F"], quiet=True).execute()
        try:
            yield
        finally:
            # So upnpd is daemon which is started in entrypoint of container.
            # It is expected to be there during all duration of natlab, except when we shortly kill it for the test.
            # The problem with shortly killing it and then starting via `conn.create_process()`,
            # we add KILL_ID as context for that process, which is then being wiped before each test by PRETEST_CLEANUPS.
            # Therefore we add DO_NOT_KILL id for it, because we need it through the session.
            await self._connection.create_process(
                ["upnpd", "eth0", "eth1"],
                quiet=True,
                kill_id="DO_NOT_KILL" + secrets.token_hex(8).upper(),
            ).execute()
