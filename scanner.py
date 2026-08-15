#!/usr/bin/env python3

import argparse
import ipaddress
import platform
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


# ============================================================
# Configuration
# ============================================================

DEFAULT_TIMEOUT = 1.0

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy"
}


# ============================================================
# Utility Functions
# ============================================================

def print_banner():
    print("=" * 60)
    print("              CUSTOM NETWORK SCANNER")
    print("=" * 60)
    print()


def is_valid_ip(ip):
    """Check whether the supplied value is a valid IPv4 address."""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def get_local_os():
    """Return the operating system running the scanner."""
    return platform.system()


# ============================================================
# Host Discovery
# ============================================================

def ping_host(ip):
    """
    Ping a single host.

    Returns:
        (ip, status, response_time)
    """

    system = get_local_os()

    if system == "Windows":
        command = [
            "ping",
            "-n",
            "1",
            "-w",
            "1000",
            str(ip)
        ]
    else:
        command = [
            "ping",
            "-c",
            "1",
            "-W",
            "1",
            str(ip)
        ]

    start = time.time()

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        elapsed = (time.time() - start) * 1000

        if result.returncode == 0:
            return str(ip), True, elapsed

    except Exception:
        pass

    return str(ip), False, None


def ping_sweep(network):
    """
    Perform a ping sweep across a CIDR network.
    """

    print("[*] Starting host discovery...")
    print(f"[*] Network: {network}")
    print()

    live_hosts = []

    with ThreadPoolExecutor(max_workers=50) as executor:

        futures = [
            executor.submit(ping_host, ip)
            for ip in ipaddress.ip_network(network).hosts()
        ]

        for future in as_completed(futures):

            ip, alive, response_time = future.result()

            if alive:
                live_hosts.append(ip)

                print(
                    f"[+] HOST UP: {ip:<15} "
                    f"Response: {response_time:.2f} ms"
                )

    print()
    print(f"[*] Hosts discovered: {len(live_hosts)}")
    print()

    return sorted(
        live_hosts,
        key=lambda x: ipaddress.ip_address(x)
    )


# ============================================================
# Port Scanning
# ============================================================

def scan_port(target, port, timeout=DEFAULT_TIMEOUT):
    """
    Attempt a TCP connection to a specific port.

    Returns:
        port number if open
        None if closed/filtered
    """

    sock = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    sock.settimeout(timeout)

    try:
        result = sock.connect_ex((target, port))

        if result == 0:
            return port

    except (socket.timeout, socket.error):
        pass

    finally:
        sock.close()

    return None


def parse_port_range(port_range):
    """
    Convert a port specification into a list.

    Examples:

        80
        1-100
        22,80,443
    """

    ports = []

    for part in port_range.split(","):

        part = part.strip()

        if "-" in part:

            start, end = part.split("-", 1)

            start = int(start)
            end = int(end)

            if start < 1 or end > 65535 or start > end:
                raise ValueError("Invalid port range")

            ports.extend(range(start, end + 1))

        else:

            port = int(part)

            if port < 1 or port > 65535:
                raise ValueError("Port must be between 1 and 65535")

            ports.append(port)

    return sorted(set(ports))


def scan_ports(target, ports):
    """
    Scan multiple TCP ports concurrently.
    """

    print("[*] Starting TCP port scan...")
    print(f"[*] Target: {target}")
    print(f"[*] Ports: {len(ports)}")
    print()

    open_ports = []

    with ThreadPoolExecutor(max_workers=100) as executor:

        futures = {
            executor.submit(scan_port, target, port): port
            for port in ports
        }

        for future in as_completed(futures):

            port = future.result()

            if port is not None:

                service = COMMON_PORTS.get(
                    port,
                    "Unknown"
                )

                open_ports.append(port)

                print(
                    f"[+] {port:<5}/tcp OPEN     "
                    f"{service}"
                )

    print()

    open_ports.sort()

    print(
        f"[*] Open ports found: "
        f"{len(open_ports)}"
    )

    print()

    return open_ports


# ============================================================
# Service Detection
# ============================================================

def grab_banner(target, port):
    """
    Attempt to retrieve a service banner.
    """

    try:

        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        sock.settimeout(2)

        sock.connect((target, port))

        # HTTP requires a request before responding
        if port in [80, 8080]:

            request = (
                "HEAD / HTTP/1.0\r\n"
                f"Host: {target}\r\n"
                "\r\n"
            )

            sock.send(request.encode())

        data = sock.recv(2048)

        sock.close()

        if data:

            return data.decode(
                errors="ignore"
            )

    except Exception:
        pass

    return None


def identify_service(target, port):
    """
    Identify a service using the port number
    and banner information.
    """

    service = COMMON_PORTS.get(
        port,
        "Unknown"
    )

    banner = grab_banner(
        target,
        port
    )

    version = "Unknown"

    if banner:

        # SSH
        if banner.startswith("SSH-"):

            service = "SSH"

            match = re.search(
                r"SSH-[0-9.]+-([^\r\n]+)",
                banner
            )

            if match:
                version = match.group(1)

        # HTTP
        elif "HTTP/" in banner:

            service = "HTTP"

            match = re.search(
                r"Server:\s*([^\r\n]+)",
                banner,
                re.IGNORECASE
            )

            if match:
                version = match.group(1)

    return service, version


def service_detection(target, open_ports):
    """
    Perform service and basic version detection.
    """

    print("=" * 60)
    print("SERVICE / VERSION DETECTION")
    print("=" * 60)

    results = []

    for port in open_ports:

        service, version = identify_service(
            target,
            port
        )

        results.append(
            (port, service, version)
        )

        print(
            f"{port:<8}/tcp "
            f"{service:<15} "
            f"{version}"
        )

    print()

    return results


# ============================================================
# OS Fingerprinting
# ============================================================

def get_ttl(target):
    """
    Obtain the TTL from a ping response.
    """

    system = get_local_os()

    if system == "Windows":

        command = [
            "ping",
            "-n",
            "1",
            target
        ]

    else:

        command = [
            "ping",
            "-c",
            "1",
            target
        ]

    try:

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=3
        )

        output = result.stdout

        match = re.search(
            r"ttl[=\s](\d+)",
            output,
            re.IGNORECASE
        )

        if match:
            return int(match.group(1))

    except Exception:
        pass

    return None


def fingerprint_os(target):
    """
    Perform a simple heuristic OS fingerprint.

    This is NOT intended to reproduce Nmap's
    complete OS fingerprinting engine.
    """

    print("=" * 60)
    print("OS FINGERPRINTING")
    print("=" * 60)

    ttl = get_ttl(target)

    if ttl is None:

        print("[-] Unable to determine TTL")
        print()

        return {
            "os": "Unknown",
            "confidence": "Low",
            "ttl": None
        }

    print(f"[*] Observed TTL: {ttl}")

    # Estimate common initial TTL values.
    if ttl <= 64:

        os_guess = "Linux / Unix"
        confidence = "Medium"

    elif ttl <= 128:

        os_guess = "Windows"
        confidence = "Medium"

    else:

        os_guess = "Network device / Other"
        confidence = "Low"

    print(f"[+] OS Guess: {os_guess}")
    print(f"[+] Confidence: {confidence}")
    print()

    return {
        "os": os_guess,
        "confidence": confidence,
        "ttl": ttl
    }


# ============================================================
# Full Scan
# ============================================================

def full_scan(target, ports):
    """
    Run all scanner capabilities against one host.
    """

    print_banner()

    print(f"Target: {target}")
    print()

    # --------------------------------------------------------
    # Host discovery
    # --------------------------------------------------------

    print("=" * 60)
    print("HOST DISCOVERY")
    print("=" * 60)

    ip, alive, response_time = ping_host(target)

    if not alive:

        print(f"[-] Host {target} appears to be DOWN.")
        return

    print(
        f"[+] Host {target} is UP "
        f"({response_time:.2f} ms)"
    )

    print()

    # --------------------------------------------------------
    # Port scan
    # --------------------------------------------------------

    open_ports = scan_ports(
        target,
        ports
    )

    # --------------------------------------------------------
    # OS detection
    # --------------------------------------------------------

    fingerprint_os(target)

    # --------------------------------------------------------
    # Service detection
    # --------------------------------------------------------

    service_detection(
        target,
        open_ports
    )

    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

    print("=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)

    print(f"Target: {target}")
    print(f"Status: UP")
    print(f"Open ports: {len(open_ports)}")

    if open_ports:

        print()
        print("Open ports:")

        for port in open_ports:

            print(
                f"  {port}/tcp - "
                f"{COMMON_PORTS.get(port, 'Unknown')}"
            )

    print()
    print("[+] Scan completed.")


# ============================================================
# Argument Parser
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="Custom Network Scanner"
    )

    parser.add_argument(
        "--target",
        help="Target IPv4 address"
    )

    parser.add_argument(
        "--network",
        help="CIDR network for ping sweep"
    )

    parser.add_argument(
        "--ports",
        default="1-1024",
        help="Port range, e.g. 1-1024 or 22,80,443"
    )

    parser.add_argument(
        "--ping-sweep",
        action="store_true",
        help="Perform host discovery"
    )

    parser.add_argument(
        "--full",
        action="store_true",
        help="Perform a complete scan"
    )

    args = parser.parse_args()

    # --------------------------------------------------------
    # Ping sweep
    # --------------------------------------------------------

    if args.ping_sweep:

        if not args.network:

            print(
                "[-] --network is required "
                "for ping sweep."
            )

            return

        try:

            ipaddress.ip_network(
                args.network,
                strict=False
            )

        except ValueError:

            print(
                "[-] Invalid network."
            )

            return

        ping_sweep(
            args.network
        )

        return

    # --------------------------------------------------------
    # Target validation
    # --------------------------------------------------------

    if not args.target:

        parser.print_help()

        return

    if not is_valid_ip(args.target):

        print(
            "[-] Invalid IPv4 address."
        )

        return

    # --------------------------------------------------------
    # Port parsing
    # --------------------------------------------------------

    try:

        ports = parse_port_range(
            args.ports
        )

    except ValueError as error:

        print(
            f"[-] {error}"
        )

        return

    # --------------------------------------------------------
    # Full scan
    # --------------------------------------------------------

    if args.full:

        full_scan(
            args.target,
            ports
        )

        return

    # --------------------------------------------------------
    # Default behavior: port scan
    # --------------------------------------------------------

    print_banner()

    print(
        f"Target: {args.target}"
    )

    print()

    scan_ports(
        args.target,
        ports
    )


if __name__ == "__main__":
    main()