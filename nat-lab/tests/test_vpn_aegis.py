"""VPN connections with the AEGIS cipher suites, negotiated with the NordLynx server (nlx) of the
Linux VM. Windows only for now: rustguard-nt runs AEGIS there."""

import base64
import pytest
from tests import config
from tests.helpers import SetupParameters
from tests.uniffi.telio_bindings import VpnConnectionConfigBuilder
from tests.utils import stun
from tests.utils.bindings import Cipher, NodeState, PathType, TelioAdapterType
from tests.utils.connection import Connection, ConnectionTag
from tests.utils.connection_util import (
    generate_connection_tracker_config,
    new_connection_raw,
)
from tests.utils.logger import log
from tests.utils.nlx import NLX_INTERFACE
from tests.utils.ping import ping

# VM_WINDOWS_1's public IP without the VPN
WINDOWS_PUBLIC_IP = "10.0.254.15"
CONNECT_TIMEOUT_S = 30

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
    try:
        await _connect_with_cipher(cipher, env)
    finally:
        await _log_cpu_diagnostics(env.connections[0].connection, "Windows", "python")
        await _log_nlx_diagnostics()


async def _log_cpu_diagnostics(connection: Connection, name: str, python: str) -> None:
    """Logs what a VM's processor offers AEGIS (see CPU_DIAGNOSTICS)"""
    script = base64.b64encode(CPU_DIAGNOSTICS.encode()).decode()
    try:
        process = await connection.create_process(
            [
                python,
                "-c",
                f"import base64;exec(base64.b64decode('{script}').decode())",
            ],
            quiet=True,
        ).execute()
        log.info("%s CPU diagnostics:\n%s", name, process.get_stdout())
        if process.get_stderr():
            log.info("%s CPU diagnostics stderr:\n%s", name, process.get_stderr())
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


async def _connect_with_cipher(cipher: Cipher, env) -> None:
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
