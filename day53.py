import time
import json
from typing import Dict, Any, List

class ContextualABACPrivacyEngine:
    def __init__(self):
        # Numeric security clearance mapping for role-based comparison
        self.role_clearance_levels: Dict[str, int] = {
            "PUBLIC_GUEST": 1,
            "INTERNAL_EMPLOYEE": 2,
            "DEPARTMENT_MANAGER": 3,
            "EXECUTIVE_ADMIN": 4
        }

    def filter_context_for_user(
        self, 
        user_profile: Dict[str, Any], 
        retrieved_documents: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Evaluates user attributes against document classification tiers to prune unauthorized context.
        """
        start_time = time.perf_counter()
        
        user_role = user_profile.get("role", "PUBLIC_GUEST")
        user_department = user_profile.get("department", "GENERAL")
        user_clearance = self.role_clearance_levels.get(user_role, 1)

        approved_documents: List[Dict[str, Any]] = []
        redacted_document_count = 0

        for doc in retrieved_documents:
            doc_classification = doc.get("classification_level", 1)
            required_department = doc.get("restricted_department", None)

            # Rule 1: Enforce Clearance Level Barrier
            if user_clearance < doc_classification:
                redacted_document_count += 1
                continue

            # Rule 2: Enforce Departmental Isolation Barrier (if restricted)
            if required_department and required_department != user_department and user_role != "EXECUTIVE_ADMIN":
                redacted_document_count += 1
                continue

            # If all privacy checks pass, include the document in context payload
            approved_documents.append({
                "doc_id": doc.get("doc_id"),
                "content": doc.get("content")
            })

        execution_time = time.perf_counter() - start_time

        return {
            "user_evaluated": user_profile.get("user_id"),
            "assigned_clearance_level": user_clearance,
            "total_retrieved_docs": len(retrieved_documents),
            "approved_docs_for_context": len(approved_documents),
            "minimization_summary": {
                "pruned_docs_count": redacted_document_count,
                "overhead_seconds": f"{execution_time:.7f}"
            },
            "sanitized_context_payload": approved_documents
        }

if __name__ == "__main__":
    print(" Initializing Phase 5: Day 53 Contextual ABAC Privacy Engine...")
    engine = ContextualABACPrivacyEngine()

    # Define user profile with standard employee clearance
    mock_user_profile = {
        "user_id": "emp_usr_4021",
        "role": "INTERNAL_EMPLOYEE",      # Level 2 Clearance
        "department": "ENGINEERING"
    }

    # Simulated retrieved documents from a RAG vector database query
    mock_retrieved_documents = [
        {
            "doc_id": "DOC-101",
            "content": "Public API documentation and setup instructions.",
            "classification_level": 1,
            "restricted_department": None
        },
        {
            "doc_id": "DOC-202",
            "content": "Internal engineering architecture diagram and deployment keys location.",
            "classification_level": 2,
            "restricted_department": "ENGINEERING"
        },
        {
            "doc_id": "DOC-303",
            "content": "Q3 Financial payroll summaries and executive compensation details.",
            "classification_level": 4,  # Requires EXECUTIVE_ADMIN
            "restricted_department": "FINANCE"
        }
    ]

    print("\n Filtering Retrieved Context Documents via Attribute-Based Access Controls:")
    result = engine.filter_context_for_user(mock_user_profile, mock_retrieved_documents)
    
    print(json.dumps(result, indent=2, ensure_ascii=False))