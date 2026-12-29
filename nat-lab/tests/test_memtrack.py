import pytest
from tests.helpers import SetupParameters, Environment
from tests.utils.bindings import TelioAdapterType
from tests.utils.connection import ConnectionTag
from tests.utils.logger import log
from tests.utils.router import IPStack


@pytest.mark.parametrize(
    "alpha_setup_params",
    [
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
            marks=pytest.mark.windows,
        ),
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_MAC,
                is_meshnet=False,
            ),
            marks=pytest.mark.mac,
        ),
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_ANDROID_1,
                adapter_type_override=TelioAdapterType.NEP_TUN,
                ip_stack=IPStack.IPv4,
                is_meshnet=False,
            ),
            marks=pytest.mark.android,
        ),
    ],
)
async def test_get_memory_usage_over_ffi(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    env: Environment,
) -> None:
    """Smoke test: get_memory_usage() works through the FFI bindings."""
    client, *_ = env.clients
    usage = await client.get_memory_usage()
    log.info(
        "libtelio memory usage on %s: %d bytes",
        client.get_connection().target_os.name,
        usage,
    )
    assert usage > 0
