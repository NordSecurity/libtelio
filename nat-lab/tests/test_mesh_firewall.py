import asyncio
import pytest
from contextlib import AsyncExitStack, nullcontext
from tests import config
from tests.helpers import SetupParameters, setup_api, Environment
from tests.mesh_api import Node
from tests.utils import testing, stun
from tests.utils.bindings import default_features, Features, TelioAdapterType
from tests.utils.connection import ConnectionTag, TargetOS
from tests.utils.connection_tracker import (
    FiveTuple,
    TCPStateSequence,
    TcpState,
    ConnectionTracker,
)
from tests.utils.connection_util import generate_connection_tracker_config
from tests.utils.logger import log
from tests.utils.netcat import NetCatServer, NetCatClient
from tests.utils.ping import ping
from tests.utils.router import IPProto, IPStack
from tests.utils.windows_tcp import wait_for_tcp_teardown
from typing import Tuple, Optional, Callable, Awaitable

SERVER_FIN_TIMEOUT_S = 10

# The nodes whose firewalls the tests exercise: NepTUN on Linux runs libfirewall in-process, the
# Windows native adapter runs it in rustguard-nt's driver (telio hands the chain over to it)
NodeSetup = Tuple[ConnectionTag, Optional[TelioAdapterType]]
LINUX_ALPHA: NodeSetup = (ConnectionTag.DOCKER_CONE_CLIENT_1, TelioAdapterType.NEP_TUN)
LINUX_BETA: NodeSetup = (ConnectionTag.DOCKER_CONE_CLIENT_2, None)
RUSTGUARD: NodeSetup = (ConnectionTag.VM_WINDOWS_1, TelioAdapterType.WINDOWS_NATIVE_TUN)

IP_STACKS = [
    (IPStack.IPv4, IPStack.IPv4, pytest.mark.ipv4),
    (IPStack.IPv6, IPStack.IPv6, pytest.mark.ipv6),
    (IPStack.IPv4v6, IPStack.IPv4v6, pytest.mark.ipv4v6),
    (IPStack.IPv4, IPStack.IPv4v6, pytest.mark.ipv4v6),
    (IPStack.IPv6, IPStack.IPv4v6, pytest.mark.ipv4v6),
]


def firewall_nodes_and_stacks(windows_side: str, windows_stacks=None):
    """Parameters `alpha_node, beta_node, alpha_ip_stack, beta_ip_stack`: the Linux pair on every
    IP stack, and the pair with `windows_side` ("alpha" or "beta", the side whose firewall the
    test exercises) on rustguard-nt, on `windows_stacks` (default: every IP stack)."""
    windows_pair = (
        (RUSTGUARD, LINUX_BETA) if windows_side == "alpha" else (LINUX_ALPHA, RUSTGUARD)
    )
    params = [
        pytest.param(LINUX_ALPHA, LINUX_BETA, alpha_stack, beta_stack, marks=mark)
        for alpha_stack, beta_stack, mark in IP_STACKS
    ]
    params += [
        pytest.param(
            *windows_pair, alpha_stack, beta_stack, marks=[mark, pytest.mark.windows]
        )
        for alpha_stack, beta_stack, mark in IP_STACKS
        if windows_stacks is None or (alpha_stack, beta_stack) in windows_stacks
    ]
    return pytest.mark.parametrize(
        "alpha_node,beta_node,alpha_ip_stack,beta_ip_stack", params
    )


def get_ips_and_stack(alpha: Node, beta: Node) -> Tuple[IPProto, str, str]:
    if alpha.ip_stack in [IPStack.IPv4, IPStack.IPv4v6]:
        return (
            IPProto.IPv4,
            testing.unpack_optional(alpha.get_ip_address(IPProto.IPv4)),
            testing.unpack_optional(beta.get_ip_address(IPProto.IPv4)),
        )

    return (
        IPProto.IPv6,
        testing.unpack_optional(alpha.get_ip_address(IPProto.IPv6)),
        testing.unpack_optional(beta.get_ip_address(IPProto.IPv6)),
    )


def _setup_params(
    connection_tag: ConnectionTag,
    adapter_type_override: Optional[TelioAdapterType] = None,
    stun_limits=(0, 0),
    features: Features = default_features(
        enable_firewall_exclusion_range="10.0.0.0/8",
    ),
) -> SetupParameters:
    return SetupParameters(
        connection_tag=connection_tag,
        adapter_type_override=adapter_type_override,
        connection_tracker_config=generate_connection_tracker_config(
            connection_tag,
            derp_1_limits=(1, 1),
            stun_limits=stun_limits,
        ),
        features=features,
    )


@firewall_nodes_and_stacks(windows_side="beta")
@pytest.mark.asyncio
@pytest.mark.libfirewall
async def test_mesh_firewall_successful_passthrough(
    setup_mesh_nodes_factory: Callable[..., Awaitable[Environment]],
    alpha_node: NodeSetup,
    beta_node: NodeSetup,
    alpha_ip_stack: IPStack,
    beta_ip_stack: IPStack,
) -> None:
    api, (alpha, beta) = setup_api([(False, alpha_ip_stack), (False, beta_ip_stack)])
    beta.set_peer_firewall_settings(alpha.id, allow_incoming_connections=False)
    env = await setup_mesh_nodes_factory(
        [
            _setup_params(*alpha_node),
            _setup_params(*beta_node),
        ],
        provided_api=api,
    )
    connection_alpha, connection_beta = [conn.connection for conn in env.connections]

    if alpha_ip_stack in [IPStack.IPv4, IPStack.IPv4v6] and beta_ip_stack in [
        IPStack.IPv4,
        IPStack.IPv4v6,
    ]:
        with pytest.raises(asyncio.TimeoutError):
            await ping(
                connection_alpha,
                testing.unpack_optional(beta.get_ip_address(IPProto.IPv4)),
                15,
            )
        await ping(
            connection_beta,
            testing.unpack_optional(alpha.get_ip_address(IPProto.IPv4)),
        )

        # this should still block
        with pytest.raises(asyncio.TimeoutError):
            await ping(
                connection_alpha,
                testing.unpack_optional(beta.get_ip_address(IPProto.IPv4)),
                15,
            )
    if alpha_ip_stack in [IPStack.IPv6, IPStack.IPv4v6] and beta_ip_stack in [
        IPStack.IPv6,
        IPStack.IPv4v6,
    ]:
        with pytest.raises(asyncio.TimeoutError):
            await ping(
                connection_alpha,
                testing.unpack_optional(beta.get_ip_address(IPProto.IPv6)),
                15,
            )

        await ping(
            connection_beta,
            testing.unpack_optional(alpha.get_ip_address(IPProto.IPv6)),
        )

        # this should still block
        with pytest.raises(asyncio.TimeoutError):
            await ping(
                connection_alpha,
                testing.unpack_optional(beta.get_ip_address(IPProto.IPv6)),
                15,
            )


@firewall_nodes_and_stacks(windows_side="beta")
@pytest.mark.asyncio
@pytest.mark.libfirewall
async def test_mesh_firewall_reject_packet(
    setup_mesh_nodes_factory: Callable[..., Awaitable[Environment]],
    alpha_node: NodeSetup,
    beta_node: NodeSetup,
    alpha_ip_stack: IPStack,
    beta_ip_stack: IPStack,
) -> None:
    api, (alpha, beta) = setup_api([(False, alpha_ip_stack), (False, beta_ip_stack)])
    beta.set_peer_firewall_settings(alpha.id, allow_incoming_connections=False)
    alpha.set_peer_firewall_settings(beta.id, allow_incoming_connections=False)
    env = await setup_mesh_nodes_factory(
        [
            _setup_params(*alpha_node),
            _setup_params(*beta_node),
        ],
        provided_api=api,
    )
    connection_alpha, connection_beta = [conn.connection for conn in env.connections]

    if alpha_ip_stack in [IPStack.IPv4, IPStack.IPv4v6] and beta_ip_stack in [
        IPStack.IPv4,
        IPStack.IPv4v6,
    ]:
        with pytest.raises(asyncio.TimeoutError):
            await ping(
                connection_alpha,
                testing.unpack_optional(beta.get_ip_address(IPProto.IPv4)),
                15,
            )

        with pytest.raises(asyncio.TimeoutError):
            await ping(
                connection_beta,
                testing.unpack_optional(alpha.get_ip_address(IPProto.IPv4)),
                15,
            )

    if alpha_ip_stack in [IPStack.IPv6, IPStack.IPv4v6] and beta_ip_stack in [
        IPStack.IPv6,
        IPStack.IPv4v6,
    ]:
        with pytest.raises(asyncio.TimeoutError):
            await ping(
                connection_alpha,
                testing.unpack_optional(beta.get_ip_address(IPProto.IPv6)),
                15,
            )

        with pytest.raises(asyncio.TimeoutError):
            await ping(
                connection_beta,
                testing.unpack_optional(alpha.get_ip_address(IPProto.IPv6)),
                15,
            )


# This test uses 'stun' and our stun client does not IPv6
@pytest.mark.asyncio
@pytest.mark.libfirewall
@pytest.mark.parametrize(
    "alpha_node",
    [pytest.param(LINUX_ALPHA), pytest.param(RUSTGUARD, marks=pytest.mark.windows)],
)
async def test_blocking_incoming_connections_from_exit_node(
    setup_mesh_nodes_factory: Callable[..., Awaitable[Environment]],
    alpha_node: NodeSetup,
) -> None:
    # This tests recreates LLT-3449
    env = await setup_mesh_nodes_factory(
        [
            _setup_params(
                *alpha_node,
                stun_limits=(1, 1),
                features=default_features(enable_firewall_exclusion_range="10.0.0.0/8"),
            ),
            _setup_params(
                ConnectionTag.DOCKER_CONE_CLIENT_2,
                stun_limits=(1, 5),
                features=default_features(enable_firewall_exclusion_range="10.0.0.0/8"),
            ),
        ],
    )
    api = env.api
    alpha, exit_node = env.nodes
    connection_alpha, connection_exit_node = [
        conn.connection for conn in env.connections
    ]
    client_alpha, client_exit_node = env.clients

    async def ping_should_work_both_ways():
        await ping(connection_alpha, exit_node.ip_addresses[0])

        await ping(connection_exit_node, alpha.ip_addresses[0])

    async def get_external_ips():
        ip_alpha = await stun.get(connection_alpha, config.STUN_SERVER)
        ip_exit_node = await stun.get(connection_exit_node, config.STUN_SERVER)
        return (ip_alpha, ip_exit_node)

    await ping_should_work_both_ways()

    # Block traffic both ways

    alpha.set_peer_firewall_settings(exit_node.id, allow_incoming_connections=False)
    await client_alpha.set_meshnet_config(api.get_meshnet_config(alpha.id))

    exit_node.set_peer_firewall_settings(alpha.id, allow_incoming_connections=False)
    await client_exit_node.set_meshnet_config(api.get_meshnet_config(exit_node.id))

    # Ping should fail both ways
    with pytest.raises(asyncio.TimeoutError):
        await ping(connection_alpha, exit_node.ip_addresses[0], 15)

    with pytest.raises(asyncio.TimeoutError):
        await ping(connection_exit_node, alpha.ip_addresses[0], 15)

    # Allow traffic both ways

    alpha.set_peer_firewall_settings(exit_node.id, allow_incoming_connections=True)
    await client_alpha.set_meshnet_config(api.get_meshnet_config(alpha.id))

    exit_node.set_peer_firewall_settings(
        alpha.id, allow_incoming_connections=True, allow_peer_traffic_routing=True
    )
    await client_exit_node.set_meshnet_config(api.get_meshnet_config(exit_node.id))

    # Ping should again work both ways

    await ping_should_work_both_ways()

    # Both nodes should have unique ips

    ip_alpha, ip_exit_node = await get_external_ips()
    assert ip_alpha != ip_exit_node

    # Start routing traffic via the exit node

    await client_exit_node.get_router().create_exit_node_route()

    await client_alpha.vpn.connect_to_exit_node(exit_node.public_key)

    # Both nodes should have the same external ip

    ip_alpha, ip_exit_node = await get_external_ips()
    assert ip_alpha == ip_exit_node

    # Ping should still work

    await ping_should_work_both_ways()

    # Block traffic from exit node

    alpha.set_peer_firewall_settings(exit_node.id, allow_incoming_connections=False)
    await client_alpha.set_meshnet_config(api.get_meshnet_config(alpha.id))

    # Ping should only work in one direction

    await ping(connection_alpha, exit_node.ip_addresses[0])

    with pytest.raises(asyncio.TimeoutError):
        await ping(connection_exit_node, alpha.ip_addresses[0], 15)

    # Check that connecting to external services still works

    ip_alpha, ip_exit_node = await get_external_ips()
    assert ip_alpha == ip_exit_node


@pytest.mark.asyncio
@pytest.mark.libfirewall
@firewall_nodes_and_stacks(
    windows_side="alpha",
    windows_stacks=[(IPStack.IPv4, IPStack.IPv4), (IPStack.IPv6, IPStack.IPv6)],
)
@pytest.mark.parametrize(
    "allow_incoming_connections,allow_peer_send_file,port,successful",
    [
        pytest.param(False, True, config.LIBDROP_PORT, True),
        pytest.param(False, False, config.LIBDROP_PORT, False),
        pytest.param(True, True, config.LIBDROP_PORT, True),
        pytest.param(True, False, config.LIBDROP_PORT, True),
        pytest.param(False, True, 12345, False),
        pytest.param(True, True, 12345, True),
        pytest.param(False, False, 12345, False),
        pytest.param(True, False, 12345, True),
    ],
)
async def test_mesh_firewall_file_share_port(
    setup_mesh_nodes_factory: Callable[..., Awaitable[Environment]],
    allow_incoming_connections: bool,
    allow_peer_send_file: bool,
    port: int,
    successful: bool,
    alpha_node: NodeSetup,
    beta_node: NodeSetup,
    alpha_ip_stack: IPStack,
    beta_ip_stack: IPStack,
) -> None:
    PORT = port

    api, (alpha, beta) = setup_api([(False, alpha_ip_stack), (False, beta_ip_stack)])
    alpha.set_peer_firewall_settings(
        beta.id,
        allow_incoming_connections=allow_incoming_connections,
        allow_peer_send_files=allow_peer_send_file,
    )
    beta.set_peer_firewall_settings(
        alpha.id,
        allow_incoming_connections=allow_incoming_connections,
        allow_peer_send_files=allow_peer_send_file,
    )

    CLIENT_PROTO, CLIENT_ALPHA_IP, CLIENT_BETA_IP = get_ips_and_stack(alpha, beta)

    env = await setup_mesh_nodes_factory(
        [
            _setup_params(*alpha_node),
            _setup_params(*beta_node),
        ],
        provided_api=api,
    )
    connection_alpha, connection_beta = [conn.connection for conn in env.connections]

    if allow_incoming_connections:
        await ping(connection_alpha, CLIENT_BETA_IP)
    else:
        with pytest.raises(asyncio.TimeoutError):
            await ping(connection_alpha, CLIENT_BETA_IP, 15)

    if allow_incoming_connections:
        await ping(connection_beta, CLIENT_ALPHA_IP)
    else:
        with pytest.raises(asyncio.TimeoutError):
            await ping(connection_beta, CLIENT_ALPHA_IP, 15)

    log.info("Start NetCat server")
    async with NetCatServer(
        connection_alpha,
        PORT,
        udp=True,
        ipv6=CLIENT_PROTO == IPProto.IPv6,
        bind_ip=CLIENT_ALPHA_IP,
    ).run() as listener:
        # wait for listening to start
        log.info("Wait for listening to start")
        await listener.listening_started()

        log.info("Start NetCat client")
        async with NetCatClient(
            connection_beta,
            CLIENT_ALPHA_IP,
            PORT,
            udp=True,
            ipv6=CLIENT_PROTO == IPProto.IPv6,
            port_scan=True,
            source_ip=CLIENT_BETA_IP,
        ).run() as client:
            # wait for client to connect
            log.info("Wait for client to connect")
            await client.connection_succeeded()

            # check for connection status according to parameter provided
            if successful:
                log.info("Wait for connection received event")
                await listener.connection_received()
            else:
                log.info("Wait for connection received event to timeout")
                with pytest.raises(asyncio.TimeoutError):
                    await asyncio.wait_for(listener.connection_received(), 5)
        log.info("Teardown client")
    log.info("Teardown server")


@pytest.mark.asyncio
@pytest.mark.libfirewall
@pytest.mark.parametrize(
    "alpha_ip_stack,beta_ip_stack",
    [
        pytest.param(
            IPStack.IPv4,
            IPStack.IPv4,
            marks=pytest.mark.ipv4,
        ),
        pytest.param(
            IPStack.IPv6,
            IPStack.IPv6,
            marks=pytest.mark.ipv6,
        ),
        pytest.param(
            IPStack.IPv4v6,
            IPStack.IPv4v6,
            marks=pytest.mark.ipv4v6,
        ),
        pytest.param(
            IPStack.IPv4,
            IPStack.IPv4v6,
            marks=pytest.mark.ipv4v6,
        ),
        pytest.param(
            IPStack.IPv6,
            IPStack.IPv4v6,
            marks=pytest.mark.ipv4v6,
        ),
    ],
)
@pytest.mark.parametrize(
    "alpha_node, beta_node",
    [
        pytest.param(
            LINUX_ALPHA, (ConnectionTag.DOCKER_CONE_CLIENT_2, TelioAdapterType.NEP_TUN)
        ),
        pytest.param(
            LINUX_ALPHA,
            (ConnectionTag.DOCKER_CONE_CLIENT_2, TelioAdapterType.LINUX_NATIVE_TUN),
        ),
        pytest.param(
            (ConnectionTag.DOCKER_CONE_CLIENT_1, TelioAdapterType.LINUX_NATIVE_TUN),
            (ConnectionTag.DOCKER_CONE_CLIENT_2, TelioAdapterType.NEP_TUN),
        ),
        # beta's firewall, which must let the teardown of its own connection through, in
        # rustguard-nt's driver
        pytest.param(LINUX_ALPHA, RUSTGUARD, marks=pytest.mark.windows),
    ],
)
async def test_mesh_firewall_tcp_stuck_in_last_ack_state_conn_kill_from_server_side(
    setup_mesh_nodes_factory: Callable[..., Awaitable[Environment]],
    alpha_node: NodeSetup,
    beta_node: NodeSetup,
    alpha_ip_stack: IPStack,
    beta_ip_stack: IPStack,
) -> None:
    api, (alpha, beta) = setup_api([(False, alpha_ip_stack), (False, beta_ip_stack)])
    beta.set_peer_firewall_settings(alpha.id, allow_incoming_connections=False)

    PORT = 12345
    CLIENT_PROTO, CLIENT_ALPHA_IP, CLIENT_BETA_IP = get_ips_and_stack(alpha, beta)

    env = await setup_mesh_nodes_factory(
        [
            _setup_params(*alpha_node),
            _setup_params(*beta_node),
        ],
        provided_api=api,
    )
    connection_alpha, connection_beta = [conn.connection for conn in env.connections]

    nc_connection = FiveTuple(protocol="tcp", dst_ip=CLIENT_ALPHA_IP, dst_port=PORT)
    # Windows has no conntrack: beta's own socket shows the teardown there (windows_tcp)
    windows_beta = connection_beta.target_os == TargetOS.Windows

    async with (
        nullcontext()
        if windows_beta
        else ConnectionTracker(
            connection_beta,
            [
                TCPStateSequence(
                    "telio-firewall-server-side-kill",
                    nc_connection,
                    [TcpState.LAST_ACK, TcpState.TIME_WAIT],
                    trailing_state=TcpState.CLOSE,
                )
            ],
        ).run()
    ) as conntrack:
        async with AsyncExitStack() as client_stack:
            async with NetCatServer(
                connection_alpha,
                PORT,
                ipv6=CLIENT_PROTO == IPProto.IPv6,
                bind_ip=CLIENT_ALPHA_IP,
            ).run() as listener:
                await listener.listening_started()

                client = await client_stack.enter_async_context(
                    NetCatClient(
                        connection_beta,
                        CLIENT_ALPHA_IP,
                        PORT,
                        ipv6=CLIENT_PROTO == IPProto.IPv6,
                        source_ip=CLIENT_BETA_IP,
                    ).run()
                )
                await asyncio.gather(
                    listener.connection_received(), client.connection_succeeded()
                )

            if windows_beta:
                # the server's FIN got through beta's firewall: Windows' netcat (bin/netcat.py)
                # closes its socket on EOF and exits, instead of staying in CLOSE_WAIT
                await asyncio.wait_for(client.is_done(), SERVER_FIN_TIMEOUT_S)
            else:
                assert conntrack is not None
                await asyncio.wait_for(
                    conntrack.wait_for_tcp_state(nc_connection, TcpState.FIN_WAIT),
                    SERVER_FIN_TIMEOUT_S,
                )

        # kill server and check what is happening in conntrack events
        # if everything is correct -> conntrack should show LAST_ACK -> TIME_WAIT
        # if something goes wrong, it will be stuck at LAST_ACK state
        if windows_beta:
            await wait_for_tcp_teardown(
                connection_beta, CLIENT_ALPHA_IP, PORT, SERVER_FIN_TIMEOUT_S
            )
        else:
            assert conntrack is not None
            await conntrack.wait_for_no_violations()


@pytest.mark.asyncio
@pytest.mark.libfirewall
@pytest.mark.parametrize(
    "alpha_ip_stack,beta_ip_stack",
    [
        pytest.param(
            IPStack.IPv4,
            IPStack.IPv4,
            marks=pytest.mark.ipv4,
        ),
        pytest.param(
            IPStack.IPv6,
            IPStack.IPv6,
            marks=pytest.mark.ipv6,
        ),
        pytest.param(
            IPStack.IPv4v6,
            IPStack.IPv4v6,
            marks=pytest.mark.ipv4v6,
        ),
        pytest.param(
            IPStack.IPv4,
            IPStack.IPv4v6,
            marks=pytest.mark.ipv4v6,
        ),
        pytest.param(
            IPStack.IPv6,
            IPStack.IPv4v6,
            marks=pytest.mark.ipv4v6,
        ),
    ],
)
@pytest.mark.parametrize(
    "alpha_node, beta_node",
    [
        pytest.param(
            LINUX_ALPHA, (ConnectionTag.DOCKER_CONE_CLIENT_2, TelioAdapterType.NEP_TUN)
        ),
        pytest.param(
            LINUX_ALPHA,
            (ConnectionTag.DOCKER_CONE_CLIENT_2, TelioAdapterType.LINUX_NATIVE_TUN),
        ),
        pytest.param(
            (ConnectionTag.DOCKER_CONE_CLIENT_1, TelioAdapterType.LINUX_NATIVE_TUN),
            (ConnectionTag.DOCKER_CONE_CLIENT_2, TelioAdapterType.NEP_TUN),
        ),
        # beta's firewall, which must let the teardown of its own connection through, in
        # rustguard-nt's driver
        pytest.param(LINUX_ALPHA, RUSTGUARD, marks=pytest.mark.windows),
    ],
)
async def test_mesh_firewall_tcp_stuck_in_last_ack_state_conn_kill_from_client_side(
    setup_mesh_nodes_factory: Callable[..., Awaitable[Environment]],
    alpha_node: NodeSetup,
    beta_node: NodeSetup,
    alpha_ip_stack: IPStack,
    beta_ip_stack: IPStack,
) -> None:
    api, (alpha, beta) = setup_api([(False, alpha_ip_stack), (False, beta_ip_stack)])
    beta.set_peer_firewall_settings(alpha.id, allow_incoming_connections=False)

    PORT = 12345
    CLIENT_PROTO, CLIENT_ALPHA_IP, CLIENT_BETA_IP = get_ips_and_stack(alpha, beta)

    env = await setup_mesh_nodes_factory(
        [
            _setup_params(*alpha_node),
            _setup_params(*beta_node),
        ],
        provided_api=api,
    )
    connection_alpha, connection_beta = [conn.connection for conn in env.connections]
    # Windows has no conntrack: beta's own socket shows the teardown there (windows_tcp)
    windows_beta = connection_beta.target_os == TargetOS.Windows

    async with (
        nullcontext()
        if windows_beta
        else ConnectionTracker(
            connection_beta,
            [
                TCPStateSequence(
                    "nc",
                    FiveTuple(protocol="tcp", dst_ip=CLIENT_ALPHA_IP, dst_port=PORT),
                    [TcpState.LAST_ACK, TcpState.TIME_WAIT],
                    trailing_state=TcpState.CLOSE,
                )
            ],
        ).run()
    ) as conntrack:
        async with NetCatServer(
            connection_alpha,
            PORT,
            ipv6=CLIENT_PROTO == IPProto.IPv6,
            bind_ip=CLIENT_ALPHA_IP,
        ).run() as listener:
            await listener.listening_started()

            async with NetCatClient(
                connection_beta,
                CLIENT_ALPHA_IP,
                PORT,
                detached=True,
                ipv6=CLIENT_PROTO == IPProto.IPv6,
                source_ip=CLIENT_BETA_IP,
            ).run() as client:
                await asyncio.gather(
                    listener.connection_received(), client.connection_succeeded()
                )

            # kill client and check what is happening in conntrack events
            # if everything is correct -> conntrack should show LAST_ACK -> TIME_WAIT
            # if something goes wrong, it will be stuck at LAST_ACK state
            if windows_beta:
                await wait_for_tcp_teardown(
                    connection_beta, CLIENT_ALPHA_IP, PORT, SERVER_FIN_TIMEOUT_S
                )
            else:
                assert conntrack is not None
                await conntrack.wait_for_no_violations()
