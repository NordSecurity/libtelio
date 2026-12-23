"""VPN connections with the AEGIS cipher suites, negotiated with the NordLynx server (nlx) of the
Linux VM. Windows only for now: rustguard-nt runs AEGIS there."""

import asyncio
import base64
import hashlib
import pytest
import time
from pathlib import Path
from tests import config
from tests.helpers import SetupParameters
from tests.libtelio_client import Client
from tests.test_pq import (
    PQ_REKEY_SUCCESS_LOG,
    PQ_VERSIONS,
    SHORT_PQ_REKEY_INTERVAL_S,
    inspect_preshared_key,
)
from tests.uniffi.telio_bindings import ConnectionConfig, VpnConnectionConfigBuilder
from tests.utils import stun
from tests.utils.bindings import Cipher, NodeState, PathType, TelioAdapterType
from tests.utils.connection import Connection, ConnectionTag, TargetOS
from tests.utils.connection_util import (
    generate_connection_tracker_config,
    new_connection_raw,
)
from tests.utils.logger import log
from tests.utils.nlx import NLX_INTERFACE, find_pq_client_public_key, read_nlx_peers
from tests.utils.ping import ping
from typing import Dict, List, Optional

# VM_WINDOWS_1's public IP without the VPN
WINDOWS_PUBLIC_IP = "10.0.254.15"
CONNECT_TIMEOUT_S = 30
# Long enough for the driver to give up on an initiation nobody answers, a few times over
NO_CONNECTION_TIMEOUT_S = 20

ALL_CIPHERS = [
    pytest.param(Cipher.AEGIS256, id="aegis256"),
    pytest.param(Cipher.AEGIS256X2, id="aegis256x2"),
    pytest.param(Cipher.AEGIS256X4, id="aegis256x4"),
    # the baseline: the same path with stock WireGuard's cipher
    pytest.param(Cipher.CHACHA20_POLY1305, id="chacha20poly1305"),
]

# ICMP payloads sent with Don't Fragment set through the tunnel, both ways: around the 16, 32 and
# 64-byte blocks of AEGIS-256, -256X2 and -256X4 (where tail handling differs), and up to the
# largest one the tunnel's MTU (1420) carries unfragmented: 1420 - 20 (IPv4) - 8 (ICMP)
PING_PAYLOAD_SIZES = [
    1,
    15,
    16,
    17,
    31,
    32,
    33,
    63,
    64,
    65,
    127,
    128,
    129,
    500,
    1000,
    1392,
]
# photo.png, which the photo album serves (Python's http.server, bin/photo-album), here
PHOTO = Path(__file__).resolve().parents[1] / "data" / "photo.png"
PHOTO_DOWNLOADS = 20
# WireGuard whitepaper 6.1: the initiator starts a new handshake when it sends data over a
# session older than this
WG_REKEY_AFTER_TIME_S = 120
# How long past that a new handshake may take: keepalives, polling and the handshake itself
REKEY_SLACK_S = 40
REKEY_TRAFFIC_INTERVAL_S = 5

# What the NLX server makes of the client's handshakes: whether its WireGuard (kernel module or
# nlx) runs AEGIS at all, and why it drops an initiation. bin/nordlynx enables the wireguard
# module's debug log, which reports dropped packets ("Invalid packet ...") in dmesg.
NLX_DIAGNOSTICS = f"""
section() {{ echo; echo "===== $1"; }}
section 'kernel and modules'
uname -a
lsmod | grep -iE 'wireguard|nlx' || echo 'no wireguard/nlx module loaded'
for module in $(lsmod | awk 'NR > 1 && /wireguard|nlx/ {{print $1}}'); do
  modinfo "$module" | grep -vE '^(alias|depends|retpoline|intree|sig_|signer|sig_key|sig_hashalgo|signature):'
  ls /sys/module/"$module"/parameters 2>/dev/null \
    && grep -H . /sys/module/"$module"/parameters/* 2>/dev/null
done
section 'versions'
nlx --version 2>&1 || nlx version 2>&1 || true
nlx-ns --version 2>&1 || true
dpkg -l 2>/dev/null | grep -iE 'nlx|nordlynx|wireguard' || true
section 'interface'
ip -d link show {NLX_INTERFACE} 2>&1 || true
nlx show {NLX_INTERFACE} 2>&1 || true
section 'AEGIS / cipher settings'
grep -rniE 'aegis|cipher' /etc/nlx* /etc/nordlynx* /etc/systemd/system/nlx* \
  /lib/systemd/system/nlx* /usr/lib/systemd/system/nlx* 2>/dev/null | head -50 \
  || echo 'nothing in nlx config or units'
systemctl cat nlx-ns 2>/dev/null | head -40 || true
section 'dmesg (wireguard / nlx)'
dmesg | grep -iE 'wireguard|nlx' | tail -100 || true
section 'cpu: what the kernel, and so the nordlynx module, sees'
grep -m1 'model name' /proc/cpuinfo
flags=$(grep -m1 '^flags' /proc/cpuinfo)
for f in aes avx avx2 avx512f avx512vl vaes vpclmulqdq xsave; do
  printf '%s=%s ' "$f" "$(echo " $flags " | grep -qw "$f" && echo yes || echo no)"
done
echo
dmesg | grep -E 'x86/fpu' || true
echo "nordlynx supported_ciphers: $(cat /sys/module/nordlynx/supported_ciphers 2>&1)"
dmesg | grep -i 'aegis' | tail -20 || true
section 'nlx-ns journal'
journalctl -u nlx-ns --no-pager -n 100 2>&1 || true
true
"""

# What a processor offers AEGIS, as libaegis (rustguard-nt's AEGIS) decides it (libaegis'
# src/common/cpu.c, _runtime_intel_cpu_features): the CPUID bits and the OS-enabled register state
# (XCR0) it reads, then its verdicts, which rustguard-nt's suite offer follows
# (rustguard-nt-driver core/src/crypto/suite.rs: X2 needs VAES and AVX2, X4 VAES and AVX-512F).
# Also the OS' own view. Runs on a VM's Python, Windows or Linux (each with its calling
# convention), sent base64-encoded so that cmd's quoting over SSH leaves it alone.
CPU_DIAGNOSTICS = r"""
import ctypes
import mmap
import sys

WINDOWS = sys.platform == "win32"
KEEP = []

def bit(value, n):
    return (value >> n) & 1 == 1

def machine_code(code, restype, *argtypes):
    if WINDOWS:
        k = ctypes.windll.kernel32
        k.VirtualAlloc.restype = ctypes.c_void_p
        k.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
        # MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE
        address = k.VirtualAlloc(None, len(code), 0x3000, 0x40)
        ctypes.memmove(address, code, len(code))
    else:
        memory = mmap.mmap(-1, len(code), prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        memory.write(code)
        KEEP.append(memory)
        address = ctypes.addressof(ctypes.c_char.from_buffer(memory))
    return ctypes.CFUNCTYPE(restype, *argtypes)(address)

if WINDOWS:
    # cpuid(leaf: ecx, subleaf: edx, out[4]: r8): push rbx; mov eax, ecx; mov ecx, edx; cpuid;
    # mov [r8], eax; mov [r8+4], ebx; mov [r8+8], ecx; mov [r8+12], edx; pop rbx; ret
    CPUID = bytes.fromhex("53 89c8 89d1 0fa2 418900 41895804 41894808 4189500c 5b c3")
    # xgetbv(index: ecx): xgetbv; shl rdx, 32; or rax, rdx; ret
    XGETBV = bytes.fromhex("0f01d0 48c1e220 4809d0 c3")
else:
    # cpuid(leaf: edi, subleaf: esi, out[4]: rdx): push rbx; mov r8, rdx; mov eax, edi;
    # mov ecx, esi; cpuid; the same stores to [r8]; pop rbx; ret
    CPUID = bytes.fromhex("53 4989d0 89f8 89f1 0fa2 418900 41895804 41894808 4189500c 5b c3")
    # xgetbv(index: edi): mov ecx, edi; xgetbv; shl rdx, 32; or rax, rdx; ret
    XGETBV = bytes.fromhex("89f9 0f01d0 48c1e220 4809d0 c3")

if WINDOWS:
    import winreg

    k = ctypes.windll.kernel32
    name = winreg.QueryValueEx(
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"),
        "ProcessorNameString",
    )[0]
    print("cpu:", name.strip())
    k.GetEnabledXStateFeatures.restype = ctypes.c_uint64
    xstate = k.GetEnabledXStateFeatures()
    print("windows: enabled xstate features", hex(xstate),
          "| AVX state:", bit(xstate, 2),
          "| AVX-512 state (opmask, ZMM_Hi256, Hi16_ZMM):", bit(xstate, 5) and bit(xstate, 6) and bit(xstate, 7))
    print("windows: IsProcessorFeaturePresent AVX:", k.IsProcessorFeaturePresent(39),
          "AVX2:", k.IsProcessorFeaturePresent(40), "AVX512F:", k.IsProcessorFeaturePresent(41))
else:
    with open("/proc/cpuinfo") as cpuinfo:
        lines = cpuinfo.read().splitlines()
    name = next((l.split(":", 1)[1] for l in lines if l.startswith("model name")), "?")
    flags = next((l.split(":", 1)[1].split() for l in lines if l.startswith("flags")), [])
    print("cpu:", name.strip())
    print("linux: /proc/cpuinfo", " ".join(f"{f}={f in flags}" for f in
          ("aes", "avx", "avx2", "avx512f", "vaes", "xsave")))

try:
    regs = (ctypes.c_uint32 * 4)()
    cpuid = machine_code(CPUID, None, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32 * 4))
    cpuid(1, 0, ctypes.byref(regs))
    ecx1 = regs[2]
    cpuid(7, 0, ctypes.byref(regs))
    ebx7, ecx7 = regs[1], regs[2]
    print("cpuid.1 ecx", hex(ecx1), "| cpuid.7 ebx", hex(ebx7), "ecx", hex(ecx7))
    aesni, xsave, osxsave, avx = bit(ecx1, 25), bit(ecx1, 26), bit(ecx1, 27), bit(ecx1, 28)
    avx2, avx512f, vaes = bit(ebx7, 5), bit(ebx7, 16), bit(ecx7, 9)
    print("cpuid: AES-NI", aesni, "XSAVE", xsave, "OSXSAVE", osxsave, "AVX", avx,
          "AVX2", avx2, "AVX-512F", avx512f, "VAES", vaes)
    xcr0 = 0
    if avx and xsave and osxsave:
        xcr0 = machine_code(XGETBV, ctypes.c_uint64, ctypes.c_uint32)(0)
    print("xcr0", hex(xcr0))
    has_avx = avx and xsave and osxsave and bit(xcr0, 1) and bit(xcr0, 2)
    has_avx2 = has_avx and avx2
    has_vaes = has_avx and aesni and vaes
    has_avx512f = has_avx2 and avx512f and bit(xcr0, 5) and bit(xcr0, 6) and bit(xcr0, 7)
    print("libaegis: has_hardware_aes", aesni and has_avx, "| has_vaes_avx2", has_vaes and has_avx2,
          "| uses_avx512", has_vaes and has_avx512f)
    print("rustguard-nt would offer: AEGIS256", aesni and has_avx,
          "| AEGIS256X2", aesni and has_avx and has_vaes and has_avx2,
          "| AEGIS256X4", aesni and has_avx and has_vaes and has_avx512f)
except Exception as e:
    print("cpuid/xgetbv check failed:", repr(e))
"""


@pytest.fixture(name="vpn_tags")
def _vpn_tags() -> list:
    return [ConnectionTag.VM_LINUX_NLX_1]


def _windows_setup_params() -> SetupParameters:
    """VM_WINDOWS_1 on rustguard-nt, VPN only. Without connection tracking, as these tests connect
    more than once, roam and rekey"""
    return SetupParameters(
        connection_tag=ConnectionTag.VM_WINDOWS_1,
        adapter_type_override=TelioAdapterType.WINDOWS_NATIVE_TUN,
        is_meshnet=False,
    )


def windows_client() -> pytest.MarkDecorator:
    """alpha_setup_params of a test on VM_WINDOWS_1: a SetupParameters of the test's own, as
    fixtures (TestPqWithCipher's) change its features"""
    return pytest.mark.parametrize(
        "alpha_setup_params",
        [pytest.param(_windows_setup_params(), id="VM_WINDOWS_1-WINDOWSNATIVETUN")],
    )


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
@pytest.mark.parametrize("cipher", ALL_CIPHERS)
async def test_vpn_connection_with_cipher(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    cipher: Cipher,
    env,
) -> None:
    """Connect to the nlx server offering only `cipher`: the session must run it on both ends,
    the CONNECTED event must report it, and traffic must go through the VPN."""
    try:
        alpha_conn, alpha_client = env.connections[0].connection, env.clients[0]
        ip = await stun.get(alpha_conn, config.STUN_SERVER)
        assert ip == WINDOWS_PUBLIC_IP, f"wrong public IP before connecting to VPN {ip}"

        await _connect_with_ciphers(alpha_client, [cipher], cipher)
        await _assert_server_cipher(env.nodes[0].public_key, cipher)
        node = alpha_client.get_runtime().get_peer_info(_nlx_public_key())
        assert node is not None and node.is_vpn and node.is_exit
        assert node.selected_cipher == cipher, f"event reports {node.selected_cipher}"

        await ping(alpha_conn, config.PHOTO_ALBUM_IP)
        ip = await stun.get(alpha_conn, config.STUN_SERVER)
        assert (
            ip == config.NLX_SERVER["ipv4"]
        ), f"wrong public IP when connected to VPN {ip}"
    finally:
        await _log_diagnostics(env)


@pytest.mark.windows
@pytest.mark.nlx
@windows_client()
@pytest.mark.parametrize("cipher", ALL_CIPHERS)
async def test_vpn_data_integrity_with_cipher(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    cipher: Cipher,
    env,
) -> None:
    """Packets of every size around the suites' block sizes, up to the tunnel's MTU, go through
    unfragmented and intact both ways, and a download through the tunnel arrives byte for byte.
    """
    try:
        alpha_conn, alpha_client = env.connections[0].connection, env.clients[0]
        await _connect_with_ciphers(alpha_client, [cipher], cipher)

        for size in PING_PAYLOAD_SIZES:
            await _ping_unfragmented(alpha_conn, config.PHOTO_ALBUM_IP, size)

        expected = hashlib.sha256(PHOTO.read_bytes()).hexdigest()
        digests = (
            await _run_python(
                alpha_conn,
                "import hashlib, urllib.request\n"
                f"for _ in range({PHOTO_DOWNLOADS}):\n"
                "    with urllib.request.urlopen("
                f"'http://{config.PHOTO_ALBUM_IP}/photo.png', timeout=10) as response:\n"
                "        print(hashlib.sha256(response.read()).hexdigest())\n",
            )
        ).split()
        assert digests == [expected] * PHOTO_DOWNLOADS, f"downloads differ: {digests}"
        await _assert_session_cipher(alpha_client, env, cipher)
    finally:
        await _log_diagnostics(env)


# @pytest.mark.long
@pytest.mark.timeout(420)
@pytest.mark.windows
@pytest.mark.nlx
@windows_client()
@pytest.mark.parametrize("cipher", ALL_CIPHERS)
async def test_vpn_rekey_keeps_cipher(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    cipher: Cipher,
    env,
) -> None:
    """Past WireGuard's 120 s rekey, with traffic flowing, a new handshake happens: it must carry
    the suite again, and traffic must go on."""
    try:
        alpha_conn, alpha_client = env.connections[0].connection, env.clients[0]
        client_key = env.nodes[0].public_key
        await _connect_with_ciphers(alpha_client, [cipher], cipher)
        first_handshake = await _nlx_latest_handshake(client_key)

        deadline = time.monotonic() + WG_REKEY_AFTER_TIME_S + REKEY_SLACK_S
        latest = first_handshake
        while latest <= first_handshake and time.monotonic() < deadline:
            await ping(alpha_conn, config.PHOTO_ALBUM_IP)
            await asyncio.sleep(REKEY_TRAFFIC_INTERVAL_S)
            latest = await _nlx_latest_handshake(client_key)
        assert latest > first_handshake, (
            f"no new handshake in {WG_REKEY_AFTER_TIME_S + REKEY_SLACK_S} s"
            f" (latest at {latest})"
        )
        log.info("rekeyed %d s after the first handshake", latest - first_handshake)

        await _assert_session_cipher(alpha_client, env, cipher)
        await ping(alpha_conn, config.PHOTO_ALBUM_IP)
    finally:
        await _log_diagnostics(env)


@pytest.mark.windows
@pytest.mark.nlx
@windows_client()
@pytest.mark.parametrize(
    "ciphers",
    [
        pytest.param(
            [
                Cipher.AEGIS256,
                Cipher.CHACHA20_POLY1305,
                Cipher.AEGIS256X2,
                Cipher.CHACHA20_POLY1305,
                Cipher.AEGIS256,
            ],
            id="aegis256-chacha-aegis256x2-chacha-aegis256",
        ),
        pytest.param(
            [Cipher.AEGIS256X4, Cipher.AEGIS256, Cipher.AEGIS256X4],
            id="aegis256x4-aegis256-aegis256x4",
        ),
    ],
)
async def test_vpn_switch_cipher_between_connections(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    ciphers: List[Cipher],
    env,
) -> None:
    """Connect, disconnect and connect again with another cipher each time: every session must
    run the cipher asked for then, not one left over from before (the tunnel-wide
    AllowedCipherSuites, or the driver's "suite of the peer's last initiation")."""
    try:
        alpha_conn, alpha_client = env.connections[0].connection, env.clients[0]
        for cipher in ciphers:
            log.info("connecting with %s", cipher.name)
            await _connect_with_ciphers(alpha_client, [cipher], cipher)
            await _assert_server_cipher(env.nodes[0].public_key, cipher)
            await ping(alpha_conn, config.PHOTO_ALBUM_IP)
            await alpha_client.vpn.disconnect(
                _nlx_public_key(), timeout=CONNECT_TIMEOUT_S
            )
    finally:
        await _log_diagnostics(env)


@pytest.mark.windows
@pytest.mark.nlx
@windows_client()
@pytest.mark.parametrize(
    "offered, expected",
    [
        pytest.param(
            [Cipher.CHACHA20_POLY1305, Cipher.AEGIS256],
            Cipher.AEGIS256,
            id="chacha-aegis256",
        ),
        pytest.param(
            [Cipher.CHACHA20_POLY1305, Cipher.AEGIS256, Cipher.AEGIS256X2],
            Cipher.AEGIS256X2,
            id="chacha-aegis256-aegis256x2",
        ),
        pytest.param(
            [Cipher.AEGIS256X2, Cipher.AEGIS256, Cipher.CHACHA20_POLY1305],
            Cipher.AEGIS256X2,
            id="order-independent",
        ),
        pytest.param(
            [
                Cipher.CHACHA20_POLY1305,
                Cipher.AEGIS256,
                Cipher.AEGIS256X2,
                Cipher.AEGIS256X4,
            ],
            Cipher.AEGIS256X4,
            id="all",
        ),
    ],
)
async def test_vpn_cipher_selection(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    offered: List[Cipher],
    expected: Cipher,
    env,
) -> None:
    """With several ciphers offered, the client initiates with its preferred one, whatever their
    order: AEGIS over ChaCha20-Poly1305, and of AEGIS the most parallel (the rule the
    wireguard-nt wrapper applies for rustguard-nt; NepTUN's has to match once it runs AEGIS).
    """
    try:
        alpha_conn, alpha_client = env.connections[0].connection, env.clients[0]
        await _connect_with_ciphers(alpha_client, offered, expected)
        await _assert_server_cipher(env.nodes[0].public_key, expected)
        await ping(alpha_conn, config.PHOTO_ALBUM_IP)
    finally:
        await _log_diagnostics(env)


@pytest.mark.windows
@pytest.mark.nlx
@windows_client()
@pytest.mark.parametrize("cipher", ALL_CIPHERS)
async def test_vpn_network_switch_with_cipher(
    alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
    cipher: Cipher,
    env,
) -> None:
    """After the client moves to another network, the handshake from its new endpoint must use
    the same suite, and traffic must recover."""
    try:
        conn_manager, alpha_client = env.connections[0], env.clients[0]
        alpha_conn = conn_manager.connection
        await _connect_with_ciphers(alpha_client, [cipher], cipher)
        await ping(alpha_conn, config.PHOTO_ALBUM_IP)

        assert conn_manager.network_switcher
        await conn_manager.network_switcher.switch_to_secondary_network()
        await alpha_client.notify_network_change()
        if alpha_conn.target_os == TargetOS.Windows:
            # As test_network_switch.test_vpn_network_switch: Windows recovers faster when
            # not fed traffic straight away
            await asyncio.sleep(1.0)

        await ping(alpha_conn, config.PHOTO_ALBUM_IP)
        ip = await stun.get(alpha_conn, config.STUN_SERVER)
        assert (
            ip == config.NLX_SERVER["ipv4"]
        ), f"wrong public IP when connected to VPN {ip}"
        await _assert_session_cipher(alpha_client, env, cipher)
    finally:
        await _log_diagnostics(env)


class TestPqWithCipher:
    """Post-quantum VPN (a preshared key from pq-upgrader, rekeyed often) with each cipher: the
    handshake encrypts with the suite and mixes in the PSK, and PQ rekeys start new handshakes.
    """

    @pytest.fixture(autouse=True)
    def _mutate_pq(self, alpha_setup_params: SetupParameters, pq_version: int):
        assert alpha_setup_params.features.post_quantum_vpn is not None
        alpha_setup_params.features.post_quantum_vpn.version = pq_version
        alpha_setup_params.features.post_quantum_vpn.rekey_interval_s = (
            SHORT_PQ_REKEY_INTERVAL_S
        )

    @pytest.mark.windows
    @pytest.mark.nlx
    @windows_client()
    @pytest.mark.parametrize("pq_version", PQ_VERSIONS)
    @pytest.mark.parametrize("cipher", ALL_CIPHERS)
    async def test_pq_vpn_rekey_with_cipher(
        self,
        alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
        pq_version: int,  # pylint: disable=unused-argument
        cipher: Cipher,
        env,
    ) -> None:
        """Connect with PQ and `cipher`, then the PSK must change (a PQ rekey) while the session
        keeps the cipher and carries traffic."""
        try:
            alpha_conn, alpha_client = env.connections[0].connection, env.clients[0]
            await _connect_with_ciphers(alpha_client, [cipher], cipher, pq=True)
            await ping(alpha_conn, config.PHOTO_ALBUM_IP)

            async with new_connection_raw(ConnectionTag.VM_LINUX_NLX_1) as nlx_conn:
                preshared_before = await inspect_preshared_key(nlx_conn)
                await alpha_client.log.wait_for(PQ_REKEY_SUCCESS_LOG, incremental=True)
                preshared_after = await inspect_preshared_key(nlx_conn)
                assert (
                    preshared_after != preshared_before
                ), "Preshared key not changed on the nlx server"
                # A PQ session runs on a key of its own, not the node's
                pq_key = await find_pq_client_public_key(nlx_conn)
            await _assert_session_cipher(alpha_client, env, cipher, client_key=pq_key)

            await ping(alpha_conn, config.PHOTO_ALBUM_IP)
            ip = await stun.get(alpha_conn, config.STUN_SERVER)
            assert (
                ip == config.NLX_SERVER["ipv4"]
            ), f"wrong public IP when connected to VPN {ip}"
        finally:
            await _log_diagnostics(env)


class TestAegisAgainstStockWireguard:
    """A server without AEGIS (DOCKER_VPN_1: stock WireGuard) offered only AEGIS."""

    @pytest.fixture(name="vpn_tags")
    def _vpn_tags(self) -> list:
        return [ConnectionTag.DOCKER_VPN_1]

    @pytest.mark.windows
    @windows_client()
    async def test_aegis_only_never_connects_to_server_without_aegis(
        self,
        alpha_setup_params: SetupParameters,  # pylint: disable=unused-argument
        env,
    ) -> None:
        """The client initiates with AEGIS-256 only, which stock WireGuard drops (its message
        type is 4 bytes, the suite byte included). There is no fallback to ChaCha20-Poly1305 on
        timeout, so the connection never comes up: libtelio has to offer only the ciphers the
        server advertises. Then, offered ChaCha20-Poly1305, the same client connects."""
        alpha_conn, alpha_client = env.connections[0].connection, env.clients[0]
        server = config.WG_SERVER
        public_key = str(server["public_key"])

        with pytest.raises(asyncio.TimeoutError):
            await alpha_client.vpn.connect_with_config(
                public_key,
                _vpn_config(server, [Cipher.AEGIS256]),
                timeout=NO_CONNECTION_TIMEOUT_S,
            )
        await alpha_client.vpn.disconnect(public_key, timeout=CONNECT_TIMEOUT_S)

        await alpha_client.vpn.connect_with_config(
            public_key,
            _vpn_config(server, [Cipher.CHACHA20_POLY1305]),
            timeout=CONNECT_TIMEOUT_S,
        )
        await ping(alpha_conn, config.PHOTO_ALBUM_IP)


def _nlx_public_key() -> str:
    return str(config.NLX_SERVER["public_key"])


def _vpn_config(
    server: Dict, ciphers: List[Cipher], pq: bool = False
) -> ConnectionConfig:
    builder = VpnConnectionConfigBuilder(
        str(server["public_key"]), f"{server['ipv4']}:{server['port']}"
    )
    builder = (
        builder.with_identifier("natlabpq").force_pq()
        if pq
        else builder.with_identifier("natlab")
    )
    return builder.with_ciphers(ciphers).build()


async def _connect_with_ciphers(
    client: Client, ciphers: List[Cipher], expected: Cipher, pq: bool = False
) -> None:
    """Connects to the nlx server offering `ciphers`, then waits until the session runs
    `expected`"""
    public_key = _nlx_public_key()
    await client.vpn.connect_with_config(
        public_key,
        _vpn_config(config.NLX_SERVER, ciphers, pq),
        timeout=CONNECT_TIMEOUT_S,
    )
    await client.events.wait_for_state_peer(
        public_key,
        [NodeState.CONNECTED],
        list(PathType),
        is_exit=True,
        is_vpn=True,
        timeout=CONNECT_TIMEOUT_S,
        selected_cipher=expected,
    )


async def _assert_session_cipher(
    client: Client, env, cipher: Cipher, client_key: Optional[str] = None
) -> None:
    """The client reports `cipher` for its session with the nlx server, and the server too"""
    node = client.get_runtime().get_peer_info(_nlx_public_key())
    assert node is not None, "no nlx peer on the client"
    assert node.selected_cipher == cipher, f"client reports {node.selected_cipher}"
    await _assert_server_cipher(client_key or env.nodes[0].public_key, cipher)


async def _assert_server_cipher(client_key: str, cipher: Cipher) -> None:
    """The nlx server's session with the client runs `cipher` (`nlx show nlx0 cipher`)"""
    async with new_connection_raw(ConnectionTag.VM_LINUX_NLX_1) as nlx_conn:
        process = await nlx_conn.create_process(
            ["nlx", "show", NLX_INTERFACE, "cipher"], quiet=True
        ).execute()
    ciphers = dict(
        line.split("\t", 1)
        for line in process.get_stdout().splitlines()
        if "\t" in line
    )
    # nlx names the suites as the bindings' enum does: AEGIS256X2, CHACHA20_POLY1305, ...
    assert (
        ciphers.get(client_key, "").strip() == cipher.name
    ), f"nlx runs {ciphers.get(client_key)} for {client_key}, all: {ciphers}"


async def _nlx_latest_handshake(client_key: str) -> int:
    """The nlx server's latest handshake with the client, unix seconds"""
    async with new_connection_raw(ConnectionTag.VM_LINUX_NLX_1) as nlx_conn:
        _, peers = await read_nlx_peers(nlx_conn)
    assert client_key in peers, f"client {client_key} not a peer of nlx: {list(peers)}"
    return peers[client_key][1]


async def _ping_unfragmented(connection: Connection, ip: str, size: int) -> None:
    """Pings with a `size`-byte payload and Don't Fragment set; fails unless replies come back"""
    assert connection.target_os == TargetOS.Windows, "Windows' ping flags"
    process = await connection.create_process(
        ["ping", "-n", "2", "-f", "-l", str(size), "-w", "2000", ip], quiet=True
    ).execute()
    stdout = process.get_stdout()
    assert (
        f"Reply from {ip}: bytes={size}" in stdout
    ), f"{size}-byte ping failed:\n{stdout}"


async def _run_python(connection: Connection, code: str, python: str = "python") -> str:
    """Runs `code` with the VM's Python, base64-encoded so that cmd's quoting over SSH leaves
    it alone; returns its stdout"""
    script = base64.b64encode(code.encode()).decode()
    process = await connection.create_process(
        [python, "-c", f"import base64;exec(base64.b64decode('{script}').decode())"],
        quiet=True,
    ).execute()
    if process.get_stderr():
        log.info("python stderr:\n%s", process.get_stderr())
    return process.get_stdout()


async def _log_diagnostics(env) -> None:
    await _log_cpu_diagnostics(env.connections[0].connection, "Windows", "python")
    await _log_nlx_diagnostics()


async def _log_cpu_diagnostics(connection: Connection, name: str, python: str) -> None:
    """Logs what a VM's processor offers AEGIS (see CPU_DIAGNOSTICS)"""
    try:
        log.info(
            "%s CPU diagnostics:\n%s",
            name,
            await _run_python(connection, CPU_DIAGNOSTICS, python),
        )
    except Exception as e:  # pylint: disable=broad-exception-caught
        # diagnostics only: never hide the test's own result
        log.warning("%s CPU diagnostics failed: %r", name, e)


async def _log_nlx_diagnostics() -> None:
    """Logs what the NLX server knows about the handshakes (see NLX_DIAGNOSTICS)"""
    try:
        # A raw connection: new_connection_by_tag would start a tcpdump of its own, to the same
        # /dump.pcap as the test's, and delete it when done
        async with new_connection_raw(ConnectionTag.VM_LINUX_NLX_1) as nlx_conn:
            process = await nlx_conn.create_process(
                ["bash", "-c", NLX_DIAGNOSTICS], quiet=True
            ).execute()
            log.info("NLX diagnostics:\n%s", process.get_stdout())
            if process.get_stderr():
                log.info("NLX diagnostics stderr:\n%s", process.get_stderr())
            # The nordlynx module decides in the kernel (the cpu section above), but the same
            # user-mode view as on the client makes the two comparable
            await _log_cpu_diagnostics(nlx_conn, "NLX", "python3")
    except Exception as e:  # pylint: disable=broad-exception-caught
        # diagnostics only: never hide the test's own result
        log.warning("NLX diagnostics failed: %r", e)
