import os
import pytest
import re
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
from tests.config import get_root_path
from tests.helpers import SetupParameters, Environment
from tests.libtelio_client import Client
from tests.uniffi.libtelio_proxy import BacktraceLocation, LibtelioError
from tests.utils.connection import ConnectionTag, TargetOS
from tests.utils.debug_symbols import (
    ResolvedFunction,
    libtelio_debug_files,
    resolve_return_addresses,
)
from typing import Awaitable, Callable, Dict, List, Optional

LIBTELIO_MODULES = {"libtelio.so", "libtelio.dylib", "telio.dll"}
RELEASE_PROFILE = "release"
MARKER_SEARCH_PATTERN = re.compile(r"^\s*// backtrace-frame-marker: (\S+)\s*$")


# Helper function to find a marker in the source file. Each marker has to be unique per file!
def find_marker_line(file_path: str, marker: str) -> int:
    """Returns the number of the line below the `// backtrace-frame-marker: <marker>` comment."""
    with open(get_root_path(file_path), encoding="utf-8") as source:
        lines = [
            line_number + 1
            for line_number, line in enumerate(source, start=1)
            if (match := MARKER_SEARCH_PATTERN.match(line)) and match.group(1) == marker
        ]
    assert (
        len(lines) == 1
    ), f"expected one '{marker}' marker in {file_path}, found: {lines}"
    return lines[0]


@dataclass(frozen=True)
class ExpectedFrame:
    function: str
    # Marker before the line expected by the test, None = line number not verified
    marker: Optional[str] = None
    # handy override per OS. For case when for particulas OS test should expect a different line number
    os_markers: Optional[Dict[TargetOS, str]] = None

    def line_for(self, target_os: TargetOS, file_path: str) -> Optional[int]:
        marker = (self.os_markers or {}).get(target_os, self.marker)
        return find_marker_line(file_path, marker) if marker else None


@dataclass(frozen=True)
class ErrorSource:
    trigger: Callable[[Client], Awaitable[None]]
    message: str
    allowed_errors: List[str]
    calls_innermost_first: List[ExpectedFrame]
    # path from the project root, ie: "src/ffi.rs"
    file_path: str

    # getter for file name from file path
    @property
    def file_name(self) -> str:
        return PurePosixPath(self.file_path).name


STACK_PANIC = ErrorSource(
    trigger=lambda client: client.generate_stack_panic(),
    message="runtime_panic_test_call_stack",
    allowed_errors=[r"panicked at src.ffi\.rs"],
    calls_innermost_first=[
        ExpectedFrame("TelioError"),
        ExpectedFrame(
            "catch_ffi_panic",
            "catch_ffi_panic-panic",
            {TargetOS.Windows: "catch_ffi_panic-panic-windows"},
        ),
        ExpectedFrame("generate_stack_panic", "generate_stack_panic"),
    ],
    file_path="src/ffi.rs",
)

GENERATED_ERROR = ErrorSource(
    trigger=lambda client: client.generate_error(False),
    message="generated_error_test_call_stack",
    allowed_errors=[],
    calls_innermost_first=[
        ExpectedFrame("TelioError"),
        ExpectedFrame("quux", "quux"),
        ExpectedFrame("baz", "baz"),
        ExpectedFrame("bar", "bar"),
        ExpectedFrame("foo", "foo"),
        ExpectedFrame(
            "catch_ffi_panic",
            "catch_ffi_panic-call",
            {TargetOS.Windows: "catch_ffi_panic-call-windows"},
        ),
        ExpectedFrame(
            "generate_error",
            "generate_error",
            {TargetOS.Windows: "generate_error-windows"},
        ),
    ],
    file_path="src/ffi.rs",
)

GENERATED_ASYNC_ERROR = ErrorSource(
    trigger=lambda client: client.generate_error(True),
    message="UnknownError: PollingPeriodZero",
    allowed_errors=[],
    calls_innermost_first=[
        ExpectedFrame("quux", "quux", {TargetOS.Windows: "quux-windows"}),
        ExpectedFrame("baz", "baz"),
        ExpectedFrame("bar", "bar"),
        ExpectedFrame("foo", "foo"),
    ],
    file_path="crates/telio-core/src/device.rs",
)

ERROR_SOURCES = [
    pytest.param(STACK_PANIC, id="stack_panic"),
    pytest.param(GENERATED_ERROR, id="generated_error"),
    pytest.param(GENERATED_ASYNC_ERROR, id="generated_async_error"),
]

SETUP_PARAMS = [
    pytest.param(
        SetupParameters(
            connection_tag=ConnectionTag.DOCKER_CONE_CLIENT_1,
            is_meshnet=False,
        ),
    ),
    pytest.param(
        SetupParameters(
            connection_tag=ConnectionTag.VM_WINDOWS_1,
            is_meshnet=False,
        ),
        marks=[pytest.mark.windows],
    ),
    pytest.param(
        SetupParameters(
            connection_tag=ConnectionTag.VM_MAC,
            is_meshnet=False,
        ),
        marks=[pytest.mark.mac],
    ),
]


async def trigger_error(client: Client, source: ErrorSource) -> LibtelioError:
    client.allow_errors(source.allowed_errors)
    with pytest.raises(LibtelioError, match=source.message) as error:
        await source.trigger(client)
    return error.value


def libtelio_frames(error: LibtelioError) -> List[BacktraceLocation]:
    return [
        location for location in error.backtrace if location.module in LIBTELIO_MODULES
    ]


def verify_calls_in_order(
    source: ErrorSource, functions: List[ResolvedFunction], target_os: TargetOS
) -> None:
    remaining = iter(functions)
    for frame in source.calls_innermost_first:
        resolved = next(
            (
                function
                for function in remaining
                if frame.function in function.function
                and PureWindowsPath(function.file).name == source.file_name
            ),
            None,
        )

        assert (
            resolved is not None
        ), f"{frame.function} ({source.file_name}) not found in order in: {functions}"
        expected_line = frame.line_for(target_os, source.file_path)
        if expected_line is not None:
            assert resolved.line == expected_line, (
                f"{frame.function}: expected {source.file_name}:{expected_line} "
                f"({target_os.name}), "
                f"got {resolved.file}:{resolved.line}"
            )


@pytest.mark.skipif(
    os.getenv("TELIO_BIN_PROFILE") != RELEASE_PROFILE,
    reason="only release builds have debug files",
)
@pytest.mark.parametrize("error_source", ERROR_SOURCES)
@pytest.mark.parametrize("alpha_setup_params", SETUP_PARAMS)
async def test_error_backtrace_resolves(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    error_source: ErrorSource,
    env: Environment,
) -> None:
    client, *_ = env.clients
    error = await trigger_error(client, error_source)
    frames = libtelio_frames(error)
    assert frames, f"no libtelio frame in backtrace: {error.backtrace}"
    addresses = [frame.address for frame in frames if frame.address is not None]
    assert len(addresses) == len(frames), f"libtelio frames without address: {frames}"
    target_os = client.get_connection().target_os
    library, debug = libtelio_debug_files(target_os)

    resolved = await resolve_return_addresses(library, debug, addresses)

    assert {frame.module_id for frame in frames} == {resolved.module_id}
    verify_calls_in_order(error_source, resolved.functions, target_os)
