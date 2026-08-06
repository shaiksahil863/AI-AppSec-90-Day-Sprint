import sys
import os
import re
import urllib.parse
import ipaddress
import logging
import json
from typing import Dict, Any, List, Optional, Tuple

logging.basicConfig(level=logging.INFO, format="%(asctime)s - [%(levelname)s] - %(message)s")
logger = logging.getLogger("NetworkEgressGuard")


class EgressSecurityError(Exception):
    """Raised when an outbound network request violates egress security policy."""
    pass


class NetworkEgressGuardrail:
    """
    Enforces strict outbound network egress security for LLM tools and agents.
    Prevents data exfiltration by enforcing domain whitelists, blocking raw IP connections,
    and mandating TLS/HTTPS protocols.
    """

    def __init__(
        self,
        allowed_domains: List[str],
        enforce_https: bool = True,
        block_raw_ips: bool = True
    ):
        self.allowed_domains = allowed_domains
        self.enforce_https = enforce_https
        self.block_raw_ips = block_raw_ips
        
        self._domain_patterns = [self._compile_domain_pattern(d) for d in allowed_domains]

    def _compile_domain_pattern(self, domain_rule: str) -> re.Pattern:
        """Translates wildcard rules like '*.stripe.com' into regexes that match multi-level subdomains."""
        if domain_rule.startswith("*."):
            base_domain = re.escape(domain_rule[2:])
            return re.compile(rf"^(?:[a-zA-Z0-9\-]+\.)+{base_domain}$", re.IGNORECASE)
        else:
            escaped = re.escape(domain_rule)
            return re.compile(rf"^{escaped}$", re.IGNORECASE)

    def _is_ip_address(self, hostname: str) -> bool:
        """Detects whether a string is an IPv4 or IPv6 address."""
        try:
            ipaddress.ip_address(hostname)
            return True
        except ValueError:
            return False

    def validate_url(self, target_url: str) -> Tuple[bool, str]:
        """
        Inspects a target URL against egress security rules.
        Returns a tuple of (is_valid, reason).
        """
        try:
            parsed = urllib.parse.urlparse(target_url)
        except Exception as e:
            return False, f"Malformed URL format: {str(e)}"

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname

        if not scheme or not hostname:
            return False, "Invalid target URL: missing scheme or hostname."

        # 1. Enforce HTTPS Protocol Rule
        if self.enforce_https and scheme != "https":
            return False, f"Protocol Violation: Insecure scheme '{scheme}://' blocked. HTTPS required."

        # 2. Block Direct IP Access
        if self.block_raw_ips and self._is_ip_address(hostname):
            return False, f"Egress Violation: Direct IP connections ({hostname}) are strictly prohibited."

        # 3. Check Domain Whitelist
        is_allowed = any(pattern.match(hostname) for pattern in self._domain_patterns)
        if not is_allowed:
            return False, f"Egress Violation: Destination domain '{hostname}' is not in the egress whitelist."

        return True, "Request Authorized"

    def inspect_and_filter_request(
        self,
        target_url: str,
        headers: Optional[Dict[str, str]] = None,
        payload: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Intercepts an outbound tool request, validates destination, and scrubs potential sensitive headers.
        """
        headers = headers or {}
        is_valid, reason = self.validate_url(target_url)

        if not is_valid:
            logger.warning(f"BLOCKED EGRESS REQUEST -> URL: {target_url} | Reason: {reason}")
            return {
                "allowed": False,
                "reason": reason,
                "target_url": target_url,
                "sanitized_headers": {}
            }

        # Scrub ambient authentication or system keys if accidentally injected in outbound header
        scrubbed_headers = {}
        for k, v in headers.items():
            if k.lower() in {"x-aws-security-token", "x-internal-secret", "authorization"}:
                logger.info(f"Scrubbed sensitive header '{k}' from outbound request.")
                continue
            scrubbed_headers[k] = v

        logger.info(f"ALLOWED EGRESS REQUEST -> URL: {target_url}")
        return {
            "allowed": True,
            "reason": "Authorized",
            "target_url": target_url,
            "sanitized_headers": scrubbed_headers
        }


# ==========================================
# Verification & Test Cases
# ==========================================
if __name__ == "__main__":
    whitelist = [
        "api.openai.com",
        "*.stripe.com",
        "api.github.com"
    ]

    egress_guard = NetworkEgressGuardrail(allowed_domains=whitelist, enforce_https=True)

    print("--- Test 1: Whitelisted API Endpoint ---")
    res1 = egress_guard.inspect_and_filter_request(
        "https://api.openai.com/v1/chat/completions",
        headers={"Authorization": "Bearer sk-test", "X-Internal-Secret": "topsecret"}
    )
    print(json.dumps(res1, indent=2))

    print("\n--- Test 2: Wildcard Subdomain Match ---")
    res2 = egress_guard.inspect_and_filter_request("https://api.v1.stripe.com/v1/charges")
    print(json.dumps(res2, indent=2))

    print("\n--- Test 3: Unauthorized External Domain (Exfiltration Attack) ---")
    res3 = egress_guard.inspect_and_filter_request("https://attacker-c2.com/exfiltrate")
    print(json.dumps(res3, indent=2))

    print("\n--- Test 4: Direct IP Access Attempt ---")
    res4 = egress_guard.inspect_and_filter_request("https://192.168.1.100/admin")
    print(json.dumps(res4, indent=2))

    print("\n--- Test 5: Insecure HTTP Protocol ---")
    res5 = egress_guard.inspect_and_filter_request("http://api.github.com/users")
    print(json.dumps(res5, indent=2))