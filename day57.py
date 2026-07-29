import time
import json
from typing import Dict, Any, Tuple

class PerTenantFairShareBroker:
    def __init__(self, default_capacity: int = 5, refill_rate_per_sec: float = 1.0):
        """
        Initializes the Multi-Tenant Resource Fair-Share Broker.
        """
        self.default_capacity = float(default_capacity)
        self.default_refill_rate = refill_rate_per_sec
        
        # Tenant Vault state: { tenant_id: (last_update_timestamp, current_tokens, custom_capacity) }
        self.tenant_buckets: Dict[str, Tuple[float, float, float]] = {}

    def _get_tenant_bucket_state(self, tenant_id: str) -> Tuple[float, float, float]:
        """
        Calculates fluid token refills per tenant based on timestamp deltas.
        """
        now = time.time()
        
        if tenant_id not in self.tenant_buckets:
            # First request: initialize tenant to maximum capacity
            self.tenant_buckets[tenant_id] = (now, self.default_capacity, self.default_capacity)
            return now, self.default_capacity, self.default_capacity

        last_update, tokens, capacity = self.tenant_buckets[tenant_id]
        
        # Calculate time delta elapsed since last evaluation tick
        time_delta = max(0.0, now - last_update)
        
        # Calculate fractional token refill based on time elapsed
        refilled_tokens = tokens + (time_delta * self.default_refill_rate)
        current_tokens = min(capacity, refilled_tokens)
        
        # Update state mapping
        self.tenant_buckets[tenant_id] = (now, current_tokens, capacity)
        return now, current_tokens, capacity

    def consume_tenant_quota(self, tenant_id: str, tokens_requested: float = 1.0) -> Dict[str, Any]:
        """
        Evaluates tenant resource quota, deducting tokens if fair-share limits permit.
        """
        start_time = time.perf_counter()
        
        now, available_tokens, capacity = self._get_tenant_bucket_state(tenant_id)
        
        # Check if tenant has enough token capacity remaining
        if available_tokens < tokens_requested:
            execution_time = time.perf_counter() - start_time
            return {
                "verdict": "REJECTED",
                "tenant_id": tenant_id,
                "reason": f"Noisy Neighbor Prevention: Tenant '{tenant_id}' exceeded fair-share quota limits.",
                "tokens_available": round(available_tokens, 2),
                "overhead_seconds": f"{execution_time:.7f}"
            }

        # Deduct requested tokens from the tenant's isolated bucket
        remaining_tokens = available_tokens - tokens_requested
        self.tenant_buckets[tenant_id] = (now, remaining_tokens, capacity)
        
        execution_time = time.perf_counter() - start_time
        return {
            "verdict": " Fair-Share Approved",
            "tenant_id": tenant_id,
            "tokens_remaining": round(remaining_tokens, 2),
            "overhead_seconds": f"{execution_time:.7f}"
        }

if __name__ == "__main__":
    print(" Initializing Phase 6: Day 57 Multi-Tenant Fair-Share Broker...")
    broker = PerTenantFairShareBroker(default_capacity=3, refill_rate_per_sec=0.5)

    tenant_alpha = "tenant_alpha_corp"
    tenant_beta = "tenant_beta_inc"

    print("\n Simulating Request Surge from Tenant Alpha (Attempting 4 rapid requests with capacity = 3):")
    for i in range(4):
        result = broker.consume_tenant_quota(tenant_alpha)
        print(f"  Req {i+1} [Alpha]: {result['verdict']} (Remaining: {result.get('tokens_remaining', result.get('tokens_available'))})")

    print("\n Verifying Tenant Beta Availability (Ensuring Tenant Alpha's exhaustion doesn't impact Beta):")
    beta_result = broker.consume_tenant_quota(tenant_beta)
    print(json.dumps(beta_result, indent=2, ensure_ascii=False))