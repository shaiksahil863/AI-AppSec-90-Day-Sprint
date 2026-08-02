import time
import json
from typing import Dict, Any, List

# Import Phase 6 multi-tenant modules engineered on Days 55-59
from day55 import MultiTenantKeyVaultEngine
from day56 import MultiTenantContextGuard
from day57 import PerTenantFairShareBroker
from day58 import TenantHyperparameterLockdownEngine
from day59 import SystemPromptIsolationEngine

class MultiTenantIsolationCommandCenter:
    def __init__(self):
        print(" Initializing Day 60 Multi-Tenant Isolation Command Center (Phase 6 Milestone)...")
        self.key_vault = MultiTenantKeyVaultEngine()
        self.context_guard = MultiTenantContextGuard()
        self.rate_broker = PerTenantFairShareBroker(default_capacity=5, refill_rate_per_sec=1.0)
        self.param_lockdown = TenantHyperparameterLockdownEngine()
        self.prompt_engine = SystemPromptIsolationEngine()

    def process_tenant_request(
        self,
        tenant_profile: Dict[str, Any],
        request_payload: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Executes a zero-trust multi-tenant evaluation sweep across all Phase 6 isolation layers.
        """
        sweep_start = time.perf_counter()
        tenant_id = tenant_profile.get("tenant_id", "UNKNOWN")
        
        # Step 1: Quota & Fair-Share Evaluation (Day 57)
        quota_check = self.rate_broker.consume_tenant_quota(tenant_id)
        if quota_check["verdict"] == "REJECTED":
            return self._build_rejection_response("RATE_LIMIT_EXCEEDED", quota_check, sweep_start)

        # Step 2: System Prompt & Persona Isolation Check (Day 59)
        template_id = request_payload.get("template_id")
        if template_id:
            prompt_check = self.prompt_engine.resolve_isolated_system_prompt(tenant_id, template_id)
            if prompt_check["verdict"] == "REJECTED":
                return self._build_rejection_response("PROMPT_ISOLATION_BREACH", prompt_check, sweep_start)

        # Step 3: Hyperparameter & Model Parameter Lockdown (Day 58)
        raw_params = request_payload.get("hyperparameters", {})
        param_check = self.param_lockdown.validate_and_clamp_hyperparameters(tenant_profile, raw_params)
        if param_check["verdict"] == "REJECTED":
            return self._build_rejection_response("PARAMETER_LOCKDOWN_BREACH", param_check, sweep_start)

        # Step 4: Context & RAG Cross-Tenant Leakage Check (Day 56)
        candidate_docs = request_payload.get("retrieved_context", [])
        context_check = self.context_guard.sanitize_retrieved_context(tenant_id, candidate_docs)

        sweep_time = time.perf_counter() - sweep_start

        return {
            "verdict": " APPROVED_MULTI_TENANT_DISPATCH",
            "milestone": "Day 60 - Phase 6 Milestone Completed ",
            "tenant_id": tenant_id,
            "isolation_telemetry": {
                "fair_share_quota": quota_check["verdict"],
                "hyperparameters_sanitized": param_check["clamped_hyperparameters"],
                "approved_context_blocks": context_check["approved_blocks"],
                "rejected_cross_tenant_blocks": context_check["rejected_blocks_count"]
            },
            "overhead_seconds": f"{sweep_time:.7f}"
        }

    def _build_rejection_response(self, error_type: str, details: Dict[str, Any], start_time: float) -> Dict[str, Any]:
        return {
            "verdict": " REJECTED_TENANT_ISOLATION_VIOLATION",
            "error_type": error_type,
            "details": details,
            "overhead_seconds": f"{(time.perf_counter() - start_time):.7f}"
        }

if __name__ == "__main__":
    command_center = MultiTenantIsolationCommandCenter()

    # Register system prompt for Tenant Alpha
    tenant_alpha_profile = {"tenant_id": "org_alpha", "subscription_tier": "FREE_TIER"}
    command_center.prompt_engine.register_tenant_prompt("org_alpha", "AGENT_PROMPT_V1", "You are an AI for org_alpha.")

    # Valid signed document for Tenant Alpha
    valid_doc_sig = command_center.context_guard._generate_tenant_doc_signature("org_alpha", "DOC-01")

    # Simulation 1: Valid Multi-Tenant Request
    valid_request = {
        "template_id": "AGENT_PROMPT_V1",
        "hyperparameters": {"model": "gpt-4o-mini", "max_tokens": 500, "temperature": 0.5},
        "retrieved_context": [
            {"doc_id": "DOC-01", "tenant_id": "org_alpha", "tenant_signature": valid_doc_sig, "content": "Alpha data."}
        ]
    }

    print("\n Processing Valid Tenant Alpha Payload:")
    print(json.dumps(command_center.process_tenant_request(tenant_alpha_profile, valid_request), indent=2))

    # Simulation 2: Attack Attempt - Cross-Tenant Context Leakage + Model Privilege Escalation
    invalid_request = {
        "template_id": "AGENT_PROMPT_V1",
        "hyperparameters": {"model": "gpt-4o", "max_tokens": 10000}, # Unauthorized model for FREE_TIER
        "retrieved_context": []
    }

    print("\n Simulation 2: Attacker Payload (Privilege Escalation Attempt):")
    print(json.dumps(command_center.process_tenant_request(tenant_alpha_profile, invalid_request), indent=2))