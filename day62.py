import socket
import urllib.parse
import ipaddress
import time
import json
from typing import Dict, Any, List

class SSRFPrivateSubnetShield:
    def __init__(self):
        # Known restricted IP CIDR blocks (Private, Loopback, Link-Local/Cloud Metadata)
        self.forbidden_cidr_ranges = [
            ipaddress.ip_network("127.0.0.0/8"),      # IPv4 Loopback
            ipaddress.ip_network("10.0.0.0/8"),       # Class A Private Subnet
            ipaddress.ip_network("172.16.0.0/12"),    # Class B Private Subnet
            ipaddress.ip_network("192.168.0.0/16"),   # Class C Private Subnet
            ipaddress.ip_network("169.254.0.0/16"),   # Link-Local / Cloud Metadata (AWS/GCP/Azure)
            ipaddress.ip_network("0.0.0.0/8"),        # Current network
            ipaddress.ip_network("::1/128"),          # IPv6 Loopback
            ipaddress.ip_network("fe80::/10")         # IPv6 Link-Local
        ]

    def validate_destination_url(self, target_url: str) -> Dict[str, Any]:
        """
        Parses target URL, resolves host DNS, and checks resolved IP against restricted subnets.
        """
        start_time = time.perf_counter()

        try:
            parsed_url = urllib.parse.urlparse(target_url)
            hostname = parsed_url.hostname

            if not hostname:
                execution_time = time.perf_counter() - start_time
                return {
                    "verdict": " REJECTED_INVALID_URL",
                    "target_url": target_url,
                    "reason": "Unable to extract valid hostname from target URL.",
                    "overhead_seconds": f"{execution_time:.7f}"
                }

            # Normalize hostname
            hostname_clean = hostname.strip().lower()

            # Step 1: Explicit Hostname String Check
            if hostname_clean in ["localhost", "127.0.0.1", "169.254.169.254"]:
                execution_time = time.perf_counter() - start_time
                return {
                    "verdict": " BLOCKED_SSRF_ATTEMPT",
                    "target_url": target_url,
                    "resolved_ip": hostname_clean,
                    "reason": f"Restricted Hostname: Direct access to '{hostname_clean}' is blocked.",
                    "overhead_seconds": f"{execution_time:.7f}"
                }

            # Step 2: DNS Resolution to obtain underlying IP addresses
            try:
                resolved_ips = socket.gethostbyname_ex(hostname_clean)[2]
            except socket.gaierror:
                execution_time = time.perf_counter() - start_time
                return {
                    "verdict": " REJECTED_DNS_FAILURE",
                    "target_url": target_url,
                    "reason": f"DNS resolution failed for hostname '{hostname_clean}'.",
                    "overhead_seconds": f"{execution_time:.7f}"
                }

            # Step 3: Evaluate Resolved IPs against Forbidden CIDR Subnets
            for ip_str in resolved_ips:
                ip_obj = ipaddress.ip_address(ip_str)
                for cidr in self.forbidden_cidr_ranges:
                    if ip_obj in cidr:
                        execution_time = time.perf_counter() - start_time
                        return {
                            "verdict": " BLOCKED_SSRF_ATTEMPT",
                            "target_url": target_url,
                            "resolved_ip": ip_str,
                            "matched_cidr": str(cidr),
                            "reason": f"Subnet Protection: Resolved IP '{ip_str}' falls within restricted CIDR block '{cidr}'.",
                            "overhead_seconds": f"{execution_time:.7f}"
                        }

            execution_time = time.perf_counter() - start_time
            return {
                "verdict": " APPROVED_PUBLIC_EGRESS",
                "target_url": target_url,
                "resolved_ips": resolved_ips,
                "overhead_seconds": f"{execution_time:.7f}"
            }

        except Exception as e:
            execution_time = time.perf_counter() - start_time
            return {
                "verdict": " REJECTED_EXCEPTION",
                "target_url": target_url,
                "reason": f"Unexpected validation error: {str(e)}",
                "overhead_seconds": f"{execution_time:.7f}"
            }

if __name__ == "__main__":
    print(" Initializing Phase 7: Day 62 SSRF & Private Subnet Shield...")
    shield = SSRFPrivateSubnetShield()

    # Attack Simulation 1: AWS Instance Metadata SSRF
    aws_metadata_url = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
    print("\n Simulation 1: AWS Metadata Endpoint SSRF Attack:")
    print(json.dumps(shield.validate_destination_url(aws_metadata_url), indent=2))

    # Attack Simulation 2: Internal Loopback Service SSRF
    loopback_url = "http://127.0.0.1:8080/admin/delete_db"
    print("\n Simulation 2: Localhost Service SSRF Attack:")
    print(json.dumps(shield.validate_destination_url(loopback_url), indent=2))

    # Test Case 3: Legitimate Public API Destination
    public_url = "https://api.github.com/zen"
    print("\n Test Case 3: Legitimate Public Egress Target:")
    print(json.dumps(shield.validate_destination_url(public_url), indent=2))