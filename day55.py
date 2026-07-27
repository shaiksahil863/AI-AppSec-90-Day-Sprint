import hmac
import hashlib
import base64
import time
import json
from typing import Dict, Any, Optional

class MultiTenantKeyVaultEngine:
    def __init__(self, master_system_secret: str = "SYSTEM_MASTER_KMS_SECRET_KEY_99X"):
        # Master system secret used exclusively to derive isolated tenant workspace keys
        self._master_secret = master_system_secret.encode('utf-8')
        
        # Isolated Vault Storage: { tenant_id: { secret_name: encrypted_or_hashed_payload } }
        self._tenant_vaults: Dict[str, Dict[str, str]] = {}

    def _derive_tenant_key(self, tenant_id: str) -> bytes:
        """
        Uses HMAC-SHA256 HKDF pattern to derive a unique cryptographic key for a specific tenant ID.
        """
        # Key derivation function ensuring key isolation across tenants
        return hmac.new(
            self._master_secret,
            msg=f"tenant-workspace-key-derivation:{tenant_id}".encode('utf-8'),
            digestmod=hashlib.sha256
        ).digest()

    def store_tenant_secret(self, tenant_id: str, secret_name: str, secret_value: str) -> Dict[str, Any]:
        """
        Stores a secret inside a cryptographically isolated tenant vault space.
        """
        start_time = time.perf_counter()
        
        # Step 1: Derive isolated tenant key
        tenant_key = self._derive_tenant_key(tenant_id)
        
        # Step 2: Compute HMAC signature of the secret using the tenant's isolated key
        secret_signature = hmac.new(
            tenant_key,
            msg=f"{secret_name}:{secret_value}".encode('utf-8'),
            digestmod=hashlib.sha256
        ).hexdigest()

        # Step 3: Initialize vault namespace if new
        if tenant_id not in self._tenant_vaults:
            self._tenant_vaults[tenant_id] = {}

        # Store HMAC verification record in the tenant's isolated namespace
        self._tenant_vaults[tenant_id][secret_name] = secret_signature
        execution_time = time.perf_counter() - start_time

        return {
            "verdict": "Secret Vaulted",
            "tenant_id": tenant_id,
            "secret_name": secret_name,
            "tenant_key_fingerprint": hashlib.sha256(tenant_key).hexdigest()[:12],
            "overhead_seconds": f"{execution_time:.7f}"
        }

    def verify_tenant_secret(self, tenant_id: str, secret_name: str, candidate_value: str) -> Dict[str, Any]:
        """
        Verifies a secret against the tenant's isolated cryptographic vault.
        """
        start_time = time.perf_counter()

        if tenant_id not in self._tenant_vaults or secret_name not in self._tenant_vaults[tenant_id]:
            execution_time = time.perf_counter() - start_time
            return {
                "verdict": "REJECTED",
                "reason": "Tenant namespace or secret identifier not found in key vault.",
                "overhead_seconds": f"{execution_time:.7f}"
            }

        tenant_key = self._derive_tenant_key(tenant_id)
        candidate_signature = hmac.new(
            tenant_key,
            msg=f"{secret_name}:{candidate_value}".encode('utf-8'),
            digestmod=hashlib.sha256
        ).hexdigest()

        stored_signature = self._tenant_vaults[tenant_id][secret_name]
        
        # Step 4: Constant-time comparison to prevent timing attacks
        is_valid = hmac.compare_digest(candidate_signature, stored_signature)
        execution_time = time.perf_counter() - start_time

        if is_valid:
            return {
                "verdict": " Verified",
                "tenant_id": tenant_id,
                "secret_name": secret_name,
                "overhead_seconds": f"{execution_time:.7f}"
            }

        return {
            "verdict": "REJECTED",
            "reason": "Cryptographic signature mismatch. Invalid secret value supplied.",
            "overhead_seconds": f"{execution_time:.7f}"
        }

if __name__ == "__main__":
    print(" Initializing Phase 6: Day 55 Multi-Tenant Cryptographic Key Vault...")
    vault = MultiTenantKeyVaultEngine()

    tenant_a = "enterprise_corp_alpha"
    tenant_b = "finance_corp_beta"

    # Step 1: Vault secrets for two distinct tenants
    print("\n Vaulting Secrets for Tenant Alpha and Tenant Beta...")
    print(json.dumps(vault.store_tenant_secret(tenant_a, "OPENAI_API_KEY", "sk-proj-alpha-secret-123"), indent=2))
    print(json.dumps(vault.store_tenant_secret(tenant_b, "OPENAI_API_KEY", "sk-proj-beta-secret-456"), indent=2))

    # Step 2: Verify legitimate secret validation
    print("\n Verifying Tenant Alpha's Secret:")
    print(json.dumps(vault.verify_tenant_secret(tenant_a, "OPENAI_API_KEY", "sk-proj-alpha-secret-123"), indent=2))

    # Step 3: Cross-Tenant Breach Simulation (Attempting to use Tenant Alpha's key on Tenant Beta)
    print("\n Simulating Cross-Tenant Secret Substitution Attack (Alpha payload on Beta vault):")
    cross_tenant_attack = vault.verify_tenant_secret(tenant_b, "OPENAI_API_KEY", "sk-proj-alpha-secret-123")
    print(json.dumps(cross_tenant_attack, indent=2))