import re
import uuid
import time
import json
from typing import Dict, Any, List

class ReIdentificationTokenVault:
    def __init__(self):
        # Vault storage mapping session IDs to entity token bi-directional ledgers
        # Format: { session_id: { surrogate_token: raw_pii_value } }
        self._vault_ledger: Dict[str, Dict[str, str]] = {}
        
        # High-precision PII detection patterns
        self.pii_patterns: Dict[str, str] = {
            "EMAIL": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
            "PHONE": r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
            "SSN": r"\b\d{3}-\d{2}-\d{4}\b"
        }

    def detokenize_prompt(self, session_id: str, raw_prompt: str) -> Dict[str, Any]:
        """
        Replaces sensitive user PII with unique surrogate tokens and stores the mapping in the vault.
        """
        start_time = time.perf_counter()
        
        if session_id not in self._vault_ledger:
            self._vault_ledger[session_id] = {}

        session_vault = self._vault_ledger[session_id]
        tokenized_prompt = raw_prompt
        token_count = 0

        for entity_type, pattern in self.pii_patterns.items():
            matches = list(re.finditer(pattern, tokenized_prompt))
            for match in matches:
                raw_val = match.group(0)
                
                # Generate a unique deterministic surrogate token for this session
                surrogate_token = f"[{entity_type}_TOKEN_{uuid.uuid4().hex[:8].upper()}]"
                
                # Store bi-directional map in the session vault
                session_vault[surrogate_token] = raw_val
                
                # Replace raw PII with surrogate token in the outbound prompt
                tokenized_prompt = tokenized_prompt.replace(raw_val, surrogate_token)
                token_count += 1

        execution_time = time.perf_counter() - start_time
        return {
            "session_id": session_id,
            "egress_prompt": tokenized_prompt,
            "telemetry": {
                "surrogates_generated": token_count,
                "overhead_seconds": f"{execution_time:.7f}"
            }
        }

    def reidentify_completion(self, session_id: str, llm_completion_text: str) -> Dict[str, Any]:
        """
        Intercepts inbound LLM completion text and restores surrogate tokens back to original user values.
        """
        start_time = time.perf_counter()
        
        if session_id not in self._vault_ledger:
            return {
                "restored_completion": llm_completion_text,
                "warning": "No session vault ledger found. Completion returned unmodified."
            }

        session_vault = self._vault_ledger[session_id]
        restored_text = llm_completion_text
        restorations_applied = 0

        # Replace surrogate tokens back with original raw PII values
        for surrogate_token, raw_val in session_vault.items():
            if surrogate_token in restored_text:
                restored_text = restored_text.replace(surrogate_token, raw_val)
                restorations_applied += 1

        execution_time = time.perf_counter() - start_time
        return {
            "session_id": session_id,
            "restored_completion": restored_text,
            "telemetry": {
                "tokens_reidentified": restorations_applied,
                "overhead_seconds": f"{execution_time:.7f}"
            }
        }

if __name__ == "__main__":
    print(" Initializing Phase 5: Day 52 Re-Identification Token Vault...")
    vault_engine = ReIdentificationTokenVault()
    active_session = "sess_user_789_alpha"

    # Step 1: User sends prompt containing sensitive PII
    user_prompt = "Draft a confirmation letter for Alice Smith at email alice.smith@enterprise.org regarding SSN 987-65-4321."
    print(f"\n Original Raw User Prompt:\n  \"{user_prompt}\"")

    # Step 2: Egress Proxy detokenizes prompt before sending to external LLM
    egress_result = vault_engine.detokenize_prompt(active_session, user_prompt)
    print(f"\n Outbound Prompt Sent to External LLM:\n  \"{egress_result['egress_prompt']}\"")

    # Step 3: Simulated LLM processes surrogate tokens naturally and generates a response
    simulated_llm_response = (
        "Dear [EMAIL_TOKEN_A1B2C3D4], we have verified the records associated with "
        "[SSN_TOKEN_E5F6G7H8] and your request is fully processed."
    )
    # Replace simulated token placeholders with the actual generated tokens for demonstration
    for token in vault_engine._vault_ledger[active_session].keys():
        if "EMAIL" in token:
            simulated_llm_response = simulated_llm_response.replace("[EMAIL_TOKEN_A1B2C3D4]", token)
        elif "SSN" in token:
            simulated_llm_response = simulated_llm_response.replace("[SSN_TOKEN_E5F6G7H8]", token)

    print(f"\n3 Inbound Completion Received from LLM:\n  \"{simulated_llm_response}\"")

    # Step 4: Ingress Proxy re-identifies tokens back to original user values before rendering to user
    ingress_result = vault_engine.reidentify_completion(active_session, simulated_llm_response)
    print(f"\n Re-Identified Response Rendered to User:\n  \"{ingress_result['restored_completion']}\"")