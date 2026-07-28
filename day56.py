import hmac
import hashlib
import time
import json
from typing import Dict, Any, List

class MultiTenantContextGuard:
    def __init__(self, master_system_secret: str = "SYSTEM_MASTER_KMS_SECRET_KEY_99X"):
        self._master_secret = master_system_secret.encode('utf-8')

    def _generate_tenant_doc_signature(self, tenant_id: str, doc_id: str) -> str:
        """
        Generates a cryptographic signature proving a document officially belongs to a specific tenant.
        """
        return hmac.new(
            self._master_secret,
            msg=f"tenant-doc-binding:{tenant_id}:{doc_id}".encode('utf-8'),
            digestmod=hashlib.sha256
        ).hexdigest()

    def sanitize_retrieved_context(
        self, 
        active_tenant_id: str, 
        candidate_documents: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Audits retrieved documents against the active tenant ID, dropping mismatched or unverified blocks.
        """
        start_time = time.perf_counter()
        
        isolated_context: List[Dict[str, Any]] = []
        rejected_blocks: List[Dict[str, Any]] = []

        for doc in candidate_documents:
            doc_id = doc.get("doc_id", "UNKNOWN_DOC")
            doc_tenant = doc.get("tenant_id")
            doc_signature = doc.get("tenant_signature")

            # Check 1: Enforce explicit tenant_id match
            if doc_tenant != active_tenant_id:
                rejected_blocks.append({
                    "doc_id": doc_id,
                    "reason": f"Cross-Tenant Leakage Attempt: Document owned by '{doc_tenant}' attempted load into '{active_tenant_id}'."
                })
                continue

            # Check 2: Verify cryptographic tenant binding signature
            expected_signature = self._generate_tenant_doc_signature(active_tenant_id, doc_id)
            if not doc_signature or not hmac.compare_digest(doc_signature, expected_signature):
                rejected_blocks.append({
                    "doc_id": doc_id,
                    "reason": "Cryptographic Binding Failure: Document signature is invalid or tampered."
                })
                continue

            # If all checks pass, document is approved for active tenant context
            isolated_context.append({
                "doc_id": doc_id,
                "content": doc.get("content")
            })

        execution_time = time.perf_counter() - start_time

        return {
            "verdict": " Context Isolated" if not rejected_blocks else " Violations Filtered",
            "active_tenant_id": active_tenant_id,
            "total_candidates": len(candidate_documents),
            "approved_blocks": len(isolated_context),
            "rejected_blocks_count": len(rejected_blocks),
            "rejection_telemetry": rejected_blocks,
            "isolated_context_payload": isolated_context,
            "overhead_seconds": f"{execution_time:.7f}"
        }

if __name__ == "__main__":
    print(" Initializing Phase 6: Day 56 Multi-Tenant Context Isolation Guard...")
    guard = MultiTenantContextGuard()

    tenant_alpha = "org_alpha_101"
    tenant_beta = "org_beta_202"

    # Generate valid signatures for documents
    doc1_sig = guard._generate_tenant_doc_signature(tenant_alpha, "DOC-ALPHA-01")
    doc2_sig = guard._generate_tenant_doc_signature(tenant_beta, "DOC-BETA-02")
    
    # Simulated vector search results returned to Tenant Alpha's session
    retrieved_vector_results = [
        {
            "doc_id": "DOC-ALPHA-01",
            "tenant_id": tenant_alpha,
            "tenant_signature": doc1_sig,
            "content": "Tenant Alpha Q3 marketing strategy notes."
        },
        {
            "doc_id": "DOC-BETA-02", # CROSS-TENANT LEAKAGE VECTOR (Belongs to Beta)
            "tenant_id": tenant_beta,
            "tenant_signature": doc2_sig,
            "content": "Tenant Beta confidential acquisition target list."
        },
        {
            "doc_id": "DOC-ALPHA-02", # TAMPERED / UNSIGNED VECTOR
            "tenant_id": tenant_alpha,
            "tenant_signature": "INVALID_FORGED_SIGNATURE",
            "content": "Tenant Alpha internal server configuration."
        }
    ]

    print(f"\n Auditing Retrieved Context for Tenant '{tenant_alpha}':")
    result = guard.sanitize_retrieved_context(tenant_alpha, retrieved_vector_results)
    
    print(json.dumps(result, indent=2, ensure_ascii=False))