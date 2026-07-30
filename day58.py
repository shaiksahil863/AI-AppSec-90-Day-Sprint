import time
import json
from typing import Dict, Any, List

class TenantHyperparameterLockdownEngine:
    def __init__(self):
        # Tier-based parameter security policies
        self.tier_policies: Dict[str, Dict[str, Any]] = {
            "FREE_TIER": {
                "allowed_models": ["gpt-4o-mini", "claude-3-haiku"],
                "max_tokens_limit": 1024,
                "max_temperature": 0.7,
                "min_temperature": 0.0,
                "allow_custom_stop_sequences": False
            },
            "ENTERPRISE_TIER": {
                "allowed_models": ["gpt-4o-mini", "gpt-4o", "claude-3-5-sonnet", "claude-3-haiku"],
                "max_tokens_limit": 4096,
                "max_temperature": 1.0,
                "min_temperature": 0.0,
                "allow_custom_stop_sequences": True
            }
        }

    def validate_and_clamp_hyperparameters(
        self, 
        tenant_profile: Dict[str, Any], 
        requested_params: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Validates tenant hyperparameters against policy bounds, clamping or rejecting dangerous overrides.
        """
        start_time = time.perf_counter()
        
        tenant_id = tenant_profile.get("tenant_id", "UNKNOWN")
        tenant_tier = tenant_profile.get("subscription_tier", "FREE_TIER")
        
        policy = self.tier_policies.get(tenant_tier, self.tier_policies["FREE_TIER"])
        
        clamped_params: Dict[str, Any] = {}
        security_modifications: List[str] = []

        # 1. Model Eligibility Verification
        requested_model = requested_params.get("model", "gpt-4o-mini")
        if requested_model not in policy["allowed_models"]:
            execution_time = time.perf_counter() - start_time
            return {
                "verdict": "REJECTED",
                "tenant_id": tenant_id,
                "reason": f"Privilege Escalation Attempt: Model '{requested_model}' not authorized for tier '{tenant_tier}'.",
                "overhead_seconds": f"{execution_time:.7f}"
            }
        clamped_params["model"] = requested_model

        # 2. Token Limit Clamping
        requested_max_tokens = requested_params.get("max_tokens", 512)
        if requested_max_tokens > policy["max_tokens_limit"]:
            clamped_params["max_tokens"] = policy["max_tokens_limit"]
            security_modifications.append(
                f"Clamped 'max_tokens' from {requested_max_tokens} down to policy maximum {policy['max_tokens_limit']}."
            )
        else:
            clamped_params["max_tokens"] = requested_max_tokens

        # 3. Temperature Boundary Clamping
        requested_temp = requested_params.get("temperature", 0.7)
        if requested_temp > policy["max_temperature"]:
            clamped_params["temperature"] = policy["max_temperature"]
            security_modifications.append(
                f"Clamped 'temperature' from {requested_temp} down to allowed maximum {policy['max_temperature']}."
            )
        elif requested_temp < policy["min_temperature"]:
            clamped_params["temperature"] = policy["min_temperature"]
            security_modifications.append(
                f"Clamped 'temperature' from {requested_temp} up to allowed minimum {policy['min_temperature']}."
            )
        else:
            clamped_params["temperature"] = requested_temp

        # 4. Stop Sequence Enforcement
        requested_stops = requested_params.get("stop", None)
        if requested_stops and not policy["allow_custom_stop_sequences"]:
            clamped_params["stop"] = None
            security_modifications.append(
                f"Stripped custom 'stop' sequences: Not authorized for tier '{tenant_tier}'."
            )
        else:
            clamped_params["stop"] = requested_stops

        execution_time = time.perf_counter() - start_time

        return {
            "verdict": "Sanitized & Approved",
            "tenant_id": tenant_id,
            "tier_evaluated": tenant_tier,
            "security_modifications": security_modifications,
            "clamped_hyperparameters": clamped_params,
            "overhead_seconds": f"{execution_time:.7f}"
        }

if __name__ == "__main__":
    print(" Initializing Phase 6: Day 58 Tenant Hyperparameter Lockdown Engine...")
    engine = TenantHyperparameterLockdownEngine()

    # Free Tier Tenant attempting high-compute parameters and unauthorized model
    free_tenant = {
        "tenant_id": "tenant_free_101",
        "subscription_tier": "FREE_TIER"
    }

    # Attack Simulation 1: Model privilege escalation attempt
    escalation_request = {
        "model": "gpt-4o",  # Not allowed for FREE_TIER
        "max_tokens": 8192,
        "temperature": 1.5
    }

    print("\n Simulation 1: Free Tier Tenant Attempting Model Privilege Escalation:")
    print(json.dumps(engine.validate_and_clamp_hyperparameters(free_tenant, escalation_request), indent=2))

    # Attack Simulation 2: Resource exhaustion & guardrail bypass attempt on authorized model
    excessive_request = {
        "model": "gpt-4o-mini",
        "max_tokens": 128000,  # Extreme token limit request
        "temperature": 2.0,     # Extreme temperature
        "stop": ["END_SYSTEM_CONTEXT"] # Custom stop sequence injection
    }

    print("\n Simulation 2: Free Tier Tenant Requesting Extreme Hyperparameters:")
    print(json.dumps(engine.validate_and_clamp_hyperparameters(free_tenant, excessive_request), indent=2))