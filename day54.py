import hashlib
import json
import time
from typing import Dict, Any, List

class HashChainedAuditLedger:
    def __init__(self):
        # Initialize ledger state with a Genesis Block hash baseline
        self.genesis_hash = "0" * 64
        self.ledger: List[Dict[str, Any]] = []

    def _compute_block_hash(self, previous_hash: str, timestamp: float, event_type: str, payload_digest: str) -> str:
        """
        Calculates a deterministic SHA-256 cryptographic signature for a block.
        """
        block_string = f"{previous_hash}|{timestamp}|{event_type}|{payload_digest}"
        return hashlib.sha256(block_string.encode('utf-8')).hexdigest()

    def append_audit_event(self, event_type: str, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Hashes event payload and appends an immutable, cryptographic block to the ledger chain.
        """
        start_time = time.perf_counter()
        
        # Determine previous block hash link
        previous_hash = self.ledger[-1]["block_hash"] if self.ledger else self.genesis_hash
        timestamp = time.time()

        # Step 1: Create a Zero-Knowledge hash digest of sensitive event data to prevent raw storage
        serialized_payload = json.dumps(event_data, sort_keys=True)
        payload_digest = hashlib.sha256(serialized_payload.encode('utf-8')).hexdigest()

        # Step 2: Compute current block signature linked cryptographically to the previous block
        current_block_hash = self._compute_block_hash(previous_hash, timestamp, event_type, payload_digest)

        # Step 3: Construct the immutable block entry
        block_entry = {
            "block_index": len(self.ledger) + 1,
            "timestamp": timestamp,
            "event_type": event_type,
            "payload_digest": payload_digest,
            "previous_hash": previous_hash,
            "block_hash": current_block_hash
        }

        self.ledger.append(block_entry)
        execution_time = time.perf_counter() - start_time

        return {
            "verdict": " Block Committed",
            "block_index": block_entry["block_index"],
            "block_hash": current_block_hash,
            "overhead_seconds": f"{execution_time:.7f}"
        }

    def verify_ledger_integrity(self) -> Dict[str, Any]:
        """
        Traverses the entire block chain to mathematically verify cryptographic consistency.
        """
        start_time = time.perf_counter()

        for index in range(len(self.ledger)):
            current_block = self.ledger[index]
            expected_prev_hash = self.ledger[index - 1]["block_hash"] if index > 0 else self.genesis_hash

            # Check 1: Verify chain continuity
            if current_block["previous_hash"] != expected_prev_hash:
                execution_time = time.perf_counter() - start_time
                return {
                    "ledger_integrity": " CORRUPTED / TAMPERED",
                    "failed_at_block": current_block["block_index"],
                    "reason": "Previous hash link mismatch detected.",
                    "overhead_seconds": f"{execution_time:.7f}"
                }

            # Check 2: Verify internal block hash authenticity
            recomputed_hash = self._compute_block_hash(
                current_block["previous_hash"],
                current_block["timestamp"],
                current_block["event_type"],
                current_block["payload_digest"]
            )

            if current_block["block_hash"] != recomputed_hash:
                execution_time = time.perf_counter() - start_time
                return {
                    "ledger_integrity": " CORRUPTED / TAMPERED",
                    "failed_at_block": current_block["block_index"],
                    "reason": "Block hash signature mismatch detected. Payload or timestamp altered.",
                    "overhead_seconds": f"{execution_time:.7f}"
                }

        execution_time = time.perf_counter() - start_time
        return {
            "ledger_integrity": " VALID & VERIFIED",
            "total_blocks_verified": len(self.ledger),
            "overhead_seconds": f"{execution_time:.7f}"
        }

if __name__ == "__main__":
    print(" Initializing Phase 5: Day 54 Hash-Chained Audit Ledger...")
    audit_ledger = HashChainedAuditLedger()

    # Log event 1: PII Detokenization
    audit_ledger.append_audit_event("PII_REDACTION", {"user_id": "usr_99", "entities_count": 2})
    
    # Log event 2: Context Minimization
    audit_ledger.append_audit_event("ABAC_PRUNING", {"user_id": "usr_99", "docs_pruned": 1})

    print("\n Executing Initial Ledger Integrity Verification:")
    print(json.dumps(audit_ledger.verify_ledger_integrity(), indent=2))

    # Tampering Simulation: A rogue admin modifies historical event_type in block 1
    print("\n Simulating Rogue Database Tampering Attack on Historical Block 1...")
    audit_ledger.ledger[0]["event_type"] = "MALICIOUS_LOG_ALTERATION"

    print("\n Re-running Integrity Verification Post-Tampering:")
    print(json.dumps(audit_ledger.verify_ledger_integrity(), indent=2))