"""A minimal dig for hosts without one (Windows): one UDP query, the answer printed like
`dig +noall +answer`.

    python dns_query.py [@server] [-p port] [+timeout=N] [+tries=N] name [type]

Other `+` options and `-` flags of dig are accepted and ignored. Exit codes follow dig: 0 when
the server answered (NXDOMAIN included, reported on stderr), 9 when it did not, 1 on bad usage.
"""

import ipaddress
import random
import socket
import struct
import sys
from typing import NoReturn

TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}
TYPE_NAMES = {code: name for name, code in TYPES.items()}
RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}
CLASS_IN = 1


def usage(message: str) -> NoReturn:
    print(f"dns_query: {message}", file=sys.stderr)
    sys.exit(1)


def encode_name(name: str) -> bytes:
    labels = [label for label in name.rstrip(".").split(".") if label]
    return b"".join(bytes([len(label)]) + label.encode() for label in labels) + b"\0"


def decode_name(message: bytes, offset: int) -> tuple[str, int]:
    """The name at `offset` (following compression pointers), and the offset after it"""
    labels = []
    end = None
    for _ in range(128):  # bounds pointer loops
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = offset + 2
            offset = struct.unpack_from("!H", message, offset)[0] & 0x3FFF
            continue
        offset += 1
        if length == 0:
            break
        labels.append(message[offset : offset + length].decode(errors="replace"))
        offset += length
    return ".".join(labels) + ".", end if end is not None else offset


def format_rdata(message: bytes, rtype: int, offset: int, length: int) -> str:
    rdata = message[offset : offset + length]
    if rtype == TYPES["A"] and length == 4:
        return str(ipaddress.IPv4Address(rdata))
    if rtype == TYPES["AAAA"] and length == 16:
        return str(ipaddress.IPv6Address(rdata))
    if rtype in (TYPES["CNAME"], TYPES["NS"], TYPES["PTR"]):
        return decode_name(message, offset)[0]
    if rtype == TYPES["SOA"]:
        mname, next_offset = decode_name(message, offset)
        rname, next_offset = decode_name(message, next_offset)
        numbers = struct.unpack_from("!5I", message, next_offset)
        return " ".join([mname, rname] + [str(n) for n in numbers])
    return "\\# " + str(length) + " " + rdata.hex()


def query(
    server: str, port: int, name: str, qtype: int, timeout: float, tries: int
) -> bytes:
    query_id = random.randint(0, 0xFFFF)
    # header: id, flags (RD), 1 question; then the question
    packet = struct.pack("!6H", query_id, 0x0100, 1, 0, 0, 0)
    packet += encode_name(name) + struct.pack("!2H", qtype, CLASS_IN)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    for _ in range(tries):
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendto(packet, (server, port))
                while True:
                    response, _ = sock.recvfrom(65535)
                    if (
                        len(response) >= 12
                        and struct.unpack_from("!H", response)[0] == query_id
                    ):
                        return response
            # a timeout, or (Windows) an ICMP unreachable reported on the socket
            except OSError:
                continue
    print(
        f";; connection timed out; no servers could be reached ({server}#{port})",
        file=sys.stderr,
    )
    sys.exit(9)


def parse_args(argv: list) -> tuple[str, int, float, int, str, str]:
    """(server, port, timeout, tries, name, type) from dig-style arguments"""
    server, port, timeout, tries = None, 53, 5.0, 3
    positional = []
    args = iter(argv)
    for arg in args:
        if arg.startswith("@"):
            server = arg[1:]
        elif arg == "-p":
            value = next(args, None)
            if value is None:
                usage("-p needs a port")
            port = int(value)
        elif arg.startswith("+timeout="):
            timeout = float(arg.split("=", 1)[1])
        elif arg.startswith("+tries="):
            tries = max(1, int(arg.split("=", 1)[1]))
        elif not arg.startswith(("+", "-")):
            positional.append(arg)
    if server is None:
        usage("a server (@server) is required")
    if not positional:
        usage("a name is required")
    type_name = positional[1].upper() if len(positional) > 1 else "A"
    if type_name not in TYPES:
        usage(f"unsupported type {type_name}")
    return server, port, timeout, tries, positional[0], type_name


def main() -> None:
    server, port, timeout, tries, name, type_name = parse_args(sys.argv[1:])
    response = query(server, port, name, TYPES[type_name], timeout, tries)
    _, flags, qdcount, ancount, _, _ = struct.unpack_from("!6H", response)
    offset = 12
    for _ in range(qdcount):
        offset = decode_name(response, offset)[1] + 4
    for _ in range(ancount):
        rname, offset = decode_name(response, offset)
        rtype, rclass, ttl, length = struct.unpack_from("!2HIH", response, offset)
        offset += 10
        rclass_name = "IN" if rclass == CLASS_IN else f"CLASS{rclass}"
        rtype_name = TYPE_NAMES.get(rtype, f"TYPE{rtype}")
        rdata = format_rdata(response, rtype, offset, length)
        print(f"{rname}\t{ttl}\t{rclass_name}\t{rtype_name}\t{rdata}")
        offset += length
    rcode = flags & 0xF
    print(f";; status: {RCODES.get(rcode, rcode)}", file=sys.stderr)


if __name__ == "__main__":
    main()
