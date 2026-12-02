"""Read-only macOS TCP/TLS probe. Unreachable alone does NOT prove enforcement."""
import argparse
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--remote-ip", default="1.1.1.1")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--tls-host", default="cloudflare-dns.com")
    parser.add_argument("--path", default="/cdn-cgi/trace")
    parser.add_argument("--bind-interface")
    parser.add_argument("--expect", choices=["allowed", "unreachable"], required=True)
    parser.add_argument("--expected-ip")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "darwin": parser.error("Native probe requires macOS; no Windows simulation is performed.")
    if args.expect == "allowed" and not args.expected_ip: parser.error("--expected-ip required for a successful VPN test")
    for text in [args.tls_host, args.path]:
        if "\r" in text or "\n" in text: parser.error("Invalid HTTP argument")
    address = ipaddress.ip_address(args.remote_ip)
    if not 1 <= args.port <= 65535: parser.error("Invalid TCP port")
    if args.expected_ip: ipaddress.ip_address(args.expected_ip)
    # Treat a typo/nonexistent interface as a setup error, never a successful block test.
    interface_index = socket.if_nametoindex(args.bind_interface) if args.bind_interface else None
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    result = {"platform": sys.platform, "python": sys.executable, "timeUnix": time.time(),
        "target": args.remote_ip, "interface": args.bind_interface,
        "expected": args.expect, "observed": "unreachable", "publicIP": None,
        "networkAttempted": False, "standaloneProofOfEnforcement": False}
    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(8)
            if args.bind_interface:
                # Darwin netinet/in.h IP_BOUND_IF=25; netinet6/in6.h IPV6_BOUND_IF=125.
                raw.setsockopt(socket.IPPROTO_IPV6 if address.version == 6 else socket.IPPROTO_IP,
                               125 if address.version == 6 else 25, interface_index)
            result["networkAttempted"] = True
            raw.connect((args.remote_ip, args.port))
            with ssl.create_default_context().wrap_socket(raw, server_hostname=args.tls_host) as connection:
                # Completing a remote TLS handshake already disproves expected unreachability.
                result["observed"] = "allowed"
                request = f"GET {args.path} HTTP/1.1\r\nHost: {args.tls_host}\r\nConnection: close\r\n\r\n"
                connection.sendall(request.encode("ascii"))
                data = bytearray()
                while len(data) <= 32768:
                    chunk = connection.recv(4096)
                    if not chunk: break
                    data.extend(chunk)
                if len(data) > 32768: raise ValueError("Response too large")
                for line in data.decode("utf-8", errors="replace").splitlines():
                    if line.startswith("ip="): result["publicIP"] = str(ipaddress.ip_address(line[3:]))
    except Exception as error:
        result["error"] = f"{type(error).__name__}: {error}"
    passed = result["networkAttempted"] and result["observed"] == args.expect
    if args.expect == "allowed": passed = passed and result["publicIP"] == args.expected_ip
    result["expectationMatched"] = passed
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if passed else 1


if __name__ == "__main__": sys.exit(main())
