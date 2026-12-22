"""VPN connections with the AEGIS cipher suites, negotiated with the NordLynx server (nlx) of the
Linux VM. Windows only for now: rustguard-nt runs AEGIS there."""

import pytest
from tests import config
from tests.helpers import SetupParameters
from tests.uniffi.telio_bindings import VpnConnectionConfigBuilder
from tests.utils import stun
from tests.utils.bindings import Cipher, NodeState, PathType, TelioAdapterType
from tests.utils.connection import ConnectionTag
from tests.utils.connection_util import generate_connection_tracker_config
from tests.utils.ping import ping

# VM_WINDOWS_1's public IP without the VPN
WINDOWS_PUBLIC_IP = "10.0.254.15"
CONNECT_TIMEOUT_S = 30


@pytest.fixture(name="vpn_tags")
def _vpn_tags() -> list:
    return [ConnectionTag.VM_LINUX_NLX_1]


@pytest.mark.windows
@pytest.mark.nlx
@pytest.mark.parametrize(
    "alpha_setup_params",
    [
        pytest.param(
            SetupParameters(
                connection_tag=ConnectionTag.VM_WINDOWS_1,
                adapter_type_override=TelioAdapterType.WINDOWS_NATIVE_TUN,
                is_meshnet=False,
                connection_tracker_config=generate_connection_tracker_config(
                    ConnectionTag.VM_WINDOWS_1,
                    stun_limits=(1, 1),
                    nlx_1_limits=(1, 1),
                ),
            ),
        )
    ],
)
@pytest.mark.parametrize(
    "cipher",
    [
        pytest.param(Cipher.AEGIS256, id="aegis256"),
        pytest.param(Cipher.AEGIS256X2, id="aegis256x2"),
        pytest.param(Cipher.AEGIS256X4, id="aegis256x4"),
        # the baseline: the same path with stock WireGuard's cipher
        pytest.param(Cipher.CHACHA20_POLY1305, id="chacha20poly1305"),
    ],
)
async def test_vpn_connection_with_cipher(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    cipher: Cipher,
    env,
) -> None:
    """Connect to the nlx server offering only `cipher`: the session must run it, and traffic
    must go through the VPN."""
    alpha_conn, alpha_client = env.connections[0].connection, env.clients[0]
    server = config.NLX_SERVER
    public_key = str(server["public_key"])

    ip = await stun.get(alpha_conn, config.STUN_SERVER)
    assert ip == WINDOWS_PUBLIC_IP, f"wrong public IP before connecting to VPN {ip}"

    vpn_config = (
        VpnConnectionConfigBuilder(public_key, f"{server['ipv4']}:{server['port']}")
        .with_identifier("natlab")
        .with_ciphers([cipher])
        .build()
    )
    await alpha_client.vpn.connect_with_config(
        public_key, vpn_config, timeout=CONNECT_TIMEOUT_S
    )
    await alpha_client.events.wait_for_state_peer(
        public_key,
        [NodeState.CONNECTED],
        list(PathType),
        is_exit=True,
        is_vpn=True,
        timeout=CONNECT_TIMEOUT_S,
        selected_cipher=cipher,
    )

    await ping(alpha_conn, config.PHOTO_ALBUM_IP)
    ip = await stun.get(alpha_conn, config.STUN_SERVER)
    assert ip == server["ipv4"], f"wrong public IP when connected to VPN {ip}"
