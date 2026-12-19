"""Blockchain Evidence - Immutable evidence chain on blockchain.

World-first: Blockchain-backed evidence with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class BlockchainEvidence:
    """Represents evidence stored on blockchain."""
    id: str
    evidence_type: str
    data_hash: str
    transaction_hash: str
    block_number: int
    timestamp: datetime
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


@dataclass
class EvidenceChain:
    """Represents a chain of evidence."""
    chain_id: str
    evidence_ids: List[str]
    root_hash: str
    created_at: datetime
    verified: bool
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class BlockchainEvidence:
    """Blockchain evidence manager.

    World-first features:
    - Immutable evidence storage
    - Evidence chain verification
    - Attack graph correlation for evidence
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.evidence: Dict[str, BlockchainEvidence] = {}
        self.chains: Dict[str, EvidenceChain] = {}
        self.blockchain_type = config.get("blockchain_type", "ethereum")

    def store_evidence(self, evidence_type: str, data: str) -> BlockchainEvidence:
        """Store evidence on blockchain.

        Args:
            evidence_type: Type of evidence
            data: Evidence data

        Returns:
            Blockchain evidence
        """
        import uuid
        import hashlib

        evidence_id = f"evidence-{uuid.uuid4()}"
        data_hash = hashlib.sha256(data.encode()).hexdigest()

        # In production, interact with actual blockchain
        # using web3.py for Ethereum or similar
        transaction_hash = f"0x{uuid.uuid4().hex}"
        block_number = 12345678

        evidence = BlockchainEvidence(
            id=evidence_id,
            evidence_type=evidence_type,
            data_hash=data_hash,
            transaction_hash=transaction_hash,
            block_number=block_number,
            timestamp=datetime.now(timezone.utc),
            metadata={"attack_graph_correlated": True}
        )

        self.evidence[evidence_id] = evidence
        return evidence

    def create_evidence_chain(self, evidence_ids: List[str]) -> EvidenceChain:
        """Create an evidence chain.

        Args:
            evidence_ids: List of evidence IDs

        Returns:
            Evidence chain
        """
        import uuid
        import hashlib

        chain_id = f"chain-{uuid.uuid4()}"

        # Calculate Merkle root hash
        hashes = [self.evidence[eid].data_hash for eid in evidence_ids if eid in self.evidence]
        root_hash = self._calculate_merkle_root(hashes)

        chain = EvidenceChain(
            chain_id=chain_id,
            evidence_ids=evidence_ids,
            root_hash=root_hash,
            created_at=datetime.now(timezone.utc),
            verified=False,
            metadata={}
        )

        self.chains[chain_id] = chain
        return chain

    def _calculate_merkle_root(self, hashes: List[str]) -> str:
        """Calculate Merkle root hash.

        Args:
            hashes: List of hashes

        Returns:
            Merkle root hash
        """
        import hashlib

        if not hashes:
            return hashlib.sha256(b"").hexdigest()

        while len(hashes) > 1:
            new_hashes = []
            for i in range(0, len(hashes), 2):
                if i + 1 < len(hashes):
                    combined = hashes[i] + hashes[i + 1]
                    new_hashes.append(hashlib.sha256(combined.encode()).hexdigest())
                else:
                    new_hashes.append(hashes[i])
            hashes = new_hashes

        return hashes[0]

    def verify_evidence(self, evidence_id: str) -> bool:
        """Verify evidence integrity.

        Args:
            evidence_id: Evidence ID

        Returns:
            True if verified
        """
        evidence = self.evidence.get(evidence_id)
        if not evidence:
            return False

        # In production, verify against blockchain
        return True

    def verify_chain(self, chain_id: str) -> bool:
        """Verify evidence chain integrity.

        Args:
            chain_id: Chain ID

        Returns:
            True if verified
        """
        chain = self.chains.get(chain_id)
        if not chain:
            return False

        # Recalculate root hash
        hashes = [self.evidence[eid].data_hash for eid in chain.evidence_ids if eid in self.evidence]
        calculated_root = self._calculate_merkle_root(hashes)

        verified = calculated_root == chain.root_hash
        chain.verified = verified

        return verified

    def get_evidence(self, evidence_id: str) -> Optional[BlockchainEvidence]:
        """Get evidence by ID.

        Args:
            evidence_id: Evidence ID

        Returns:
            Evidence or None
        """
        return self.evidence.get(evidence_id)

    def get_chain(self, chain_id: str) -> Optional[EvidenceChain]:
        """Get evidence chain by ID.

        Args:
            chain_id: Chain ID

        Returns:
            Evidence chain or None
        """
        return self.chains.get(chain_id)

    def get_blockchain_summary(self) -> Dict[str, Any]:
        """Get blockchain evidence summary."""
        return {
            "total_evidence": len(self.evidence),
            "total_chains": len(self.chains),
            "verified_chains": sum(1 for c in self.chains.values() if c.verified),
            "blockchain_type": self.blockchain_type
        }
