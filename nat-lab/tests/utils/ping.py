import asyncio
import re
import secrets
from contextlib import asynccontextmanager
from ipaddress import ip_address
from tests.utils import testing
from tests.utils.connection import Connection, TargetOS
from tests.utils.process import Process
from tests.utils.router import IPProto, REG_IPV6ADDR, get_ip_address_type
from typing import AsyncIterator, Optional

# This utility uses the standard OS provided `ping` binaries.
# It should work for Linux, Windows and Mac.


async def ping(
    connection: Connection,
    ip: str,
    timeout: Optional[float] = None,
    enable_strace: bool = False,
) -> None:
    async with Ping(connection, ip, enable_strace).run() as ping_process:
        await asyncio.create_task(
            ping_process.wait_for_any_ping(timeout),
            name=f"ping({connection}, {ip}, {timeout})",
        )


class Ping:
    _ip: str
    _ip_proto: IPProto
    _process: Process
    _next_ping_event: asyncio.Event
    _connection: Connection

    def __init__(
        self, connection: Connection, ip: str, enable_strace: bool = False
    ) -> None:
        self._ip = ip
        self._connection = connection
        self._ip_proto = testing.unpack_optional(get_ip_address_type(ip))
        kill_id = secrets.token_hex(8).upper()

        if connection.target_os == TargetOS.Android:
            # Android's iputils ping rejects -4/-6 (IPv4 is `ping`, IPv6 is
            # `ping6`); otherwise it runs continuously like the Linux/Mac path
            # and is stopped on teardown via the kill_id.
            self._process = connection.create_process(
                [
                    ("ping" if self._ip_proto == IPProto.IPv4 else "ping6"),
                    "-p",
                    kill_id,
                    ip,
                ],
                kill_id,
                quiet=True,
            )
        elif connection.target_os == TargetOS.Windows:
            size = 600 + (int(kill_id[:2], 16) % 200)  # size 600–799 bytes
            self._process = connection.create_process(
                [
                    "ping",
                    ("-4" if self._ip_proto == IPProto.IPv4 else "-6"),
                    "-t",
                    "-l",
                    str(size),
                    "-w",
                    "1000",
                    ip,
                ],
                quiet=True,
            )
        elif connection.target_os == TargetOS.Mac:
            self._process = connection.create_process(
                [
                    ("ping" if self._ip_proto == IPProto.IPv4 else "ping6"),
                    "-p",
                    kill_id,
                    ip,
                ],
                quiet=True,
            )
        else:
            ping_command = [
                "ping",
                ("-4" if self._ip_proto == IPProto.IPv4 else "-6"),
                "-p",
                kill_id,
                ip,
            ]
            if enable_strace:
                ping_command = ["strace"] + ping_command
            self._process = connection.create_process(
                ping_command,
                kill_id,
                quiet=True,
            )
        self._next_ping_event = asyncio.Event()

    async def on_stdout(self, stdout: str) -> None:
        for line in stdout.splitlines():
            if self._ip_proto == IPProto.IPv6:
                # Only replies ("64 bytes from <ip>", Windows' "Reply from <ip>"), not headers
                # such as Windows' "Pinging <ip> with 32 bytes of data:"
                if "from " not in line:
                    continue
                result = re.findall(REG_IPV6ADDR, line.split("from ", 1)[1])
                if result and (ip_address(result[0]) == ip_address(self._ip)):
                    self._next_ping_event.set()
            else:
                if line.find(f"from {self._ip}") > 0:
                    self._next_ping_event.set()

    async def execute(self) -> None:
        await self._process.execute(stdout_callback=self.on_stdout)

    async def wait_for_next_ping(self, timeout: Optional[float] = None) -> None:
        self._next_ping_event.clear()
        await asyncio.wait_for(self._next_ping_event.wait(), timeout)
        self._next_ping_event.clear()

    async def wait_for_any_ping(self, timeout: Optional[float] = None) -> None:
        await asyncio.wait_for(self._next_ping_event.wait(), timeout)
        self._next_ping_event.clear()

    @asynccontextmanager
    async def run(self) -> AsyncIterator["Ping"]:
        async with self._process.run(stdout_callback=self.on_stdout):
            yield self
