import asyncio
from contextlib import asynccontextmanager
from tests.config import (
    LIBTELIO_BINARY_PATH_VM_MAC,
    LIBTELIO_BINARY_PATH_WINDOWS_VM,
    TERMUX_BIN_VM_ANDROID,
)
from tests.utils.connection import Connection, TargetOS
from tests.utils.logger import log
from tests.utils.output_notifier import OutputNotifier
from tests.utils.process import Process
from tests.utils.python import get_python_binary
from typing import Optional, AsyncIterator


class NetCatError(Exception):
    """Raised when the netcat process exits before reaching an expected state."""


def _get_netcat_base_command(connection: Connection) -> list[str]:
    if connection.target_os == TargetOS.Windows:
        # The same Python netcat as on macOS, copied by windows_vm_util.copy_binaries
        return [
            get_python_binary(connection),
            LIBTELIO_BINARY_PATH_WINDOWS_VM + "netcat.py",
        ]
    if connection.target_os == TargetOS.Mac:
        return [
            get_python_binary(connection),
            LIBTELIO_BINARY_PATH_VM_MAC + "netcat.py",
        ]
    if connection.target_os == TargetOS.Android:
        # Absolute path to the baked OpenBSD nc: toybox's nc (which wins on PATH)
        # lacks the -v/-z flags used below.
        return [TERMUX_BIN_VM_ANDROID + "nc"]
    return ["nc"]


class NetCat:
    """Wrapper class for the NC command"""

    def __init__(
        self,
        connection: Connection,
        host_ip: Optional[str],
        port: int,
        listen: bool = False,  # l-flag
        udp: bool = False,  # u-flag
        ipv6: bool = False,  # 6-flag
        detached: bool = False,  # d-flag
        port_scan: bool = False,  # z-flag
        source_ip: Optional[str] = None,  # s-flag
    ):
        """
        Create an instance of the nc command

        Parameters
        ----------
            connection : Connection
                Target connection to run the command on
            port : int
                Port number to connect to
            host_ip : str | None
                IP address of the host to connect to, not necessery when the listen option is used
            listen : bool
                Listen for an incoming connection rather than initiate a connection to a remote host
            udp : bool
                Use UDP instead of TCP protocol
            ipv6 : bool
                Force to use ipv6 addresses only
            detached : bool
                Do not attempt to read from stdin
            port_scan : bool
                Scan for listening daemons, without sending any data
            source_ip : str | None
                Specifies the IP of the interface which is used to send the packets
        """
        flags = "-nv"  # don't do any dns lookups and enable vebose output
        flags += "6" if ipv6 else "4"
        if listen:
            flags += "l"
        if udp:
            flags += "u"
        if detached:
            flags += "d"
        if port_scan and not listen:
            flags += "z"

        command = _get_netcat_base_command(connection)
        command.extend([flags, str(port)])

        if source_ip and not listen:
            command.insert(-1, "-s")
            command.insert(-1, source_ip)
        if host_ip:
            command.insert(-1, host_ip)

        self._process: Process = connection.create_process(command)
        self._connection: Connection = connection
        self._stdout_data: str = ""
        self._output_notifier: OutputNotifier = OutputNotifier()
        self._data_received: asyncio.Event = asyncio.Event()
        self._last_stderr: str = ""

    async def receive_data(self) -> str:
        """Receive data from stdout"""
        await self._data_received.wait()
        self._data_received.clear()
        data = self._stdout_data
        self._stdout_data = ""
        return data

    async def send_data(self, data: str) -> None:
        """Write data to stdin"""
        await self._process.escape_and_write_stdin([data])
        return None

    async def on_stdout(self, stdout: str) -> None:
        """Handle incoming data"""
        self._stdout_data += stdout
        self._data_received.set()
        return None

    async def on_stderr(self, stderr: str) -> None:
        """Handle verbose status messages"""
        line = stderr.strip()
        log.error("netcat: %s", line)
        self._last_stderr = line
        await self._output_notifier.handle_output(line)
        return None

    async def _wait_event_or_exit(self, event: asyncio.Event, label: str) -> None:
        """Wait for `event`, but fail fast if the netcat process exits first."""
        event_task = asyncio.create_task(event.wait())
        done_task = asyncio.create_task(self._process.is_done())
        try:
            done, _ = await asyncio.wait(
                {event_task, done_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if event_task in done:
                event.clear()
                return
            raise NetCatError(f"netcat exited before {label}: {self._last_stderr!r}")
        finally:
            for t in (event_task, done_task):
                if not t.done():
                    t.cancel()

    async def execute(self) -> None:
        await self._process.execute(
            stdout_callback=self.on_stdout, stderr_callback=self.on_stderr
        )

    async def is_done(self) -> None:
        await self._process.is_done()

    @asynccontextmanager
    async def run(self) -> AsyncIterator["NetCat"]:
        async with self._process.run(
            stdout_callback=self.on_stdout, stderr_callback=self.on_stderr
        ):
            await self._process.wait_stdin_ready()
            yield self


class NetCatServer(NetCat):
    """Helper class for NC server"""

    def __init__(
        self,
        connection: Connection,
        port: int,
        udp: bool = False,
        ipv6: bool = False,
        bind_ip: Optional[str] = None,
    ):
        super().__init__(connection, bind_ip, port, listen=True, udp=udp, ipv6=ipv6)
        self._listening_event: asyncio.Event = asyncio.Event()
        status = "Listening" if not udp else "Bound"
        address = bind_ip if bind_ip else "::" if ipv6 else "0.0.0.0"
        self._output_notifier.notify_output(
            f"{status} on {address} {str(port)}", self._listening_event
        )
        self._connection_event: asyncio.Event = asyncio.Event()
        self._output_notifier.notify_output(
            "Connection received", self._connection_event
        )

    @asynccontextmanager
    async def run(self) -> AsyncIterator["NetCatServer"]:
        async with self._process.run(
            stdout_callback=self.on_stdout, stderr_callback=self.on_stderr
        ):
            await self._process.wait_stdin_ready()
            yield self

    async def listening_started(self) -> None:
        """Wait for listening started event"""
        await self._wait_event_or_exit(self._listening_event, "listening started")

    async def connection_received(self) -> None:
        """Wait for connection received event"""
        await self._wait_event_or_exit(self._connection_event, "connection received")


class NetCatClient(NetCat):
    """Helper class for NC client"""

    def __init__(
        self,
        connection: Connection,
        host: str,
        port: int,
        udp: bool = False,
        ipv6: bool = False,
        detached: bool = False,
        port_scan: bool = False,
        source_ip: Optional[str] = None,
    ):
        super().__init__(
            connection,
            host,
            port,
            listen=False,
            udp=udp,
            ipv6=ipv6,
            detached=detached,
            port_scan=port_scan,
            source_ip=source_ip,
        )
        self._connection_event: asyncio.Event = asyncio.Event()
        protocol = "tcp" if not udp else "udp"
        self._output_notifier.notify_output(
            f"{port} port [{protocol}/*] succeeded",
            self._connection_event,
        )

    @asynccontextmanager
    async def run(self) -> AsyncIterator["NetCatClient"]:
        async with self._process.run(
            stdout_callback=self.on_stdout, stderr_callback=self.on_stderr
        ):
            await self._process.wait_stdin_ready()
            yield self

    async def connection_succeeded(self) -> None:
        """Wait for connection succeeded event"""
        await self._wait_event_or_exit(self._connection_event, "connection succeeded")
