import urllib.parse
import time
import json
from typing import Dict, Any, List, Set

class EgressDomainFilterEngine:
    def __init__(self, allowed_domains: List[str] = None):
        # Pre-approved domain allowlist for model providers and trusted APIs
        if allowed_domains is None:
            allowed_domains = [
                "api.openai.com",
                "api.anthropic.com",
                "api.cohere.com",
                "huggingface.co",
                "github.com"
            ]
        self.allowed_domains: Set[str] = set(allowed_domains)

    def evaluate_egress_request(self, target_url: str) -> Dict[str, Any]:
        """
        Intercepts outbound HTTP/gRPC destination URLs and enforces strict domain allowlisting.
        """
        start_time = time.perf_counter()

        try:
            parsed_url = urllib.parse.urlparse(target_url)
            hostname = parsed_url.hostname

            if not hostname:
                execution_time = time.perf_counter() - start_time
                return {
                    "verdict": " BLOCKED_MALFORMED_URL",
                    "target_url": target_url,
                    "reason": "Failed to parse a valid hostname from the target URL.",
                    "overhead_seconds": f"{execution_time:.7f}"
                }

            # Normalize hostname to lowercase
            hostname = hostname.lower()

            # Enforce Exact Match or Subdomain Match against Allowlist
            is_allowed = False
            for allowed_domain in self.allowed_domains:
                if hostname == allowed_domain or hostname.endswith("." + allowed_domain):
                    is_allowed = True
                    break

            execution_time = time.perf_counter() - start_time

            if is_allowed:
                return {
                    "verdict": "EGRESS_ALLOWED",
                    "target_url": target_url,
                    "resolved_hostname": hostname,
                    "overhead_seconds": f"{execution_time:.7f}"
                }

            return {
                "verdict": " EGRESS_BLOCKED",
                "target_url": target_url,
                "resolved_hostname": hostname,
                "reason": f"Data Exfiltration Shield: Hostname '{hostname}' is not in the pre-approved egress allowlist.",
                "overhead_seconds": f"{execution_time:.7f}"
            }

        except Exception as e:
            execution_time = time.perf_counter() - start_time
            return {
                "verdict": " BLOCKED_EXCEPTION",
                "target_url": target_url,
                "reason": f"Error parsing URL: {str(e)}",
                "overhead_seconds": f"{execution_time:.7f}"
            }

if __name__ == "__main__":
    print(" Initializing Phase 7: Day 61 Outbound Egress Policy & Domain Allowlisting Filter...")
    egress_filter = EgressDomainFilterEngine()

    # Test Case 1: Legitimate Model API Call
    valid_url = "https://api.openai.com/v1/chat/completions"
    print("\n Processing Legitimate Outbound API Request:")
    print(json.dumps(egress_filter.evaluate_egress_request(valid_url), indent=2))

    # Test Case 2: Data Exfiltration Attempt to C2 Domain
    exfil_url = "https://attacker-c2.malicious-domain.com/collect?data=stolen_keys"
    print("\n Simulation 1: Processing Unauthorized Exfiltration Request:")
    print(json.dumps(egress_filter.evaluate_egress_request(exfil_url), indent=2))

    # Test Case 3: Legitimate Subdomain Call
    subdomain_url = "https://v1.api.anthropic.com/v1/messages"
    print("\n Processing Authorized Subdomain Request:")
    print(json.dumps(egress_filter.evaluate_egress_request(subdomain_url), indent=2))