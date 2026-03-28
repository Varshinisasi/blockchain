import copy
import hashlib
import json
import os
import sys
import time
from typing import Dict, List, Optional

import requests
from fastapi import FastAPI, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from crypto_utils import generate_certificate_hash, generate_keys, normalize_pem, sign_data, verify_signature


def canonical_json(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


class Blockchain:
    def __init__(self, node_id: str):
        self.node_id = node_id
        self.difficulty = 4
        self.chain: List[dict] = []
        self.pending_transactions: List[dict] = []
        self.nodes = set()
        self.participants: Dict[str, dict] = {}
        self.metrics = {
            "blocks_mined": 0,
            "transactions_accepted": 0,
            "transactions_rejected": 0,
            "mining_times": [],
            "throughput_history": [],
            "network_delays_ms": [],
            "scalability_history": [],
            "consensus_events": 0,
            "invalid_block_rejections": 0,
            "tamper_events": 0,
            "attack_simulations": 0,
        }

        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.file_name = os.path.join(base_dir, f"blockchain_{node_id}.json")
        self.participants_file = os.path.join(base_dir, f"participants_{node_id}.json")

        if os.path.exists(self.file_name):
            with open(self.file_name, "r", encoding="utf-8") as file:
                self.chain = json.load(file)
        if os.path.exists(self.participants_file):
            with open(self.participants_file, "r", encoding="utf-8") as file:
                self.participants = json.load(file)
        if not self.chain:
            self.create_genesis_block()
            self.save_chain()

    def create_genesis_block(self) -> None:
        block = {
            "index": 1,
            "timestamp": 0,
            "transactions": [],
            "previous_hash": "0",
            "nonce": 0,
            "miner_id": "genesis",
            "difficulty": self.difficulty,
        }
        block["hash"] = self.hash_block(block)
        self.chain = [block]

    def save_chain(self) -> None:
        with open(self.file_name, "w", encoding="utf-8") as file:
            json.dump(self.chain, file, indent=2)

    def save_participants(self) -> None:
        with open(self.participants_file, "w", encoding="utf-8") as file:
            json.dump(self.participants, file, indent=2)

    def hash_block(self, block: dict) -> str:
        block_copy = copy.deepcopy(block)
        block_copy.pop("hash", None)
        return hashlib.sha256(canonical_json(block_copy)).hexdigest()

    def proof_of_work(self, block: dict) -> dict:
        block["nonce"] = 0
        computed_hash = self.hash_block(block)
        target = "0" * self.difficulty
        while not computed_hash.startswith(target):
            block["nonce"] += 1
            computed_hash = self.hash_block(block)
        block["hash"] = computed_hash
        return block

    def register_node(self, address: str) -> None:
        if not address.startswith("http"):
            address = f"http://{address}"
        self.nodes.add(address.rstrip("/"))

    def create_participant(self, participant_id: str, name: str, role: str) -> dict:
        private_key, public_key = generate_keys()
        participant = {
            "participant_id": participant_id,
            "name": name,
            "role": role,
            "public_key": public_key,
            "private_key": private_key,
            "created_at": time.time(),
        }
        self.participants[participant_id] = participant
        self.save_participants()
        return participant

    def get_last_block(self) -> dict:
        return self.chain[-1]

    def normalize_transaction(self, tx: dict) -> dict:
        normalized = copy.deepcopy(tx)
        normalized.setdefault("metadata", {})
        if normalized.get("issued_at") is not None:
            normalized["issued_at"] = float(normalized["issued_at"])
        normalized["certificate_hash"] = generate_certificate_hash(
            normalized["student_name"],
            normalized["student_id"],
            normalized["degree"],
            normalized["year"],
            normalized["institution_id"],
        )
        return normalized

    def verify_transaction(self, tx: dict, check_existing_chain: bool = True) -> (bool, str):
        required = [
            "student_name",
            "student_id",
            "degree",
            "year",
            "institution_id",
            "sender_id",
            "sender_public_key",
            "signature",
            "certificate_hash",
        ]
        missing = [field for field in required if not tx.get(field)]
        if missing:
            return False, f"Missing fields: {', '.join(missing)}"

        participant = self.participants.get(tx["sender_id"])
        if participant:
            if participant["role"] != "institution":
                return False, "Only institution participants can issue certificates"
            if normalize_pem(participant["public_key"]) != normalize_pem(tx["sender_public_key"]):
                return False, "Sender public key does not match registered participant"

        expected_hash = generate_certificate_hash(
            tx["student_name"],
            tx["student_id"],
            tx["degree"],
            tx["year"],
            tx["institution_id"],
        )
        if tx["certificate_hash"] != expected_hash:
            return False, "Certificate hash mismatch"

        payload = copy.deepcopy(tx)
        payload.pop("signature", None)
        if not verify_signature(tx["sender_public_key"], payload, tx["signature"]):
            return False, "Digital signature verification failed"

        if check_existing_chain and self.certificate_exists(tx["certificate_hash"]):
            return False, "Duplicate certificate hash already exists on-chain"

        return True, "Transaction verified"

    def certificate_exists(self, certificate_hash: str) -> bool:
        for block in self.chain:
            for tx in block.get("transactions", []):
                if tx.get("certificate_hash") == certificate_hash:
                    return True
        return False

    def add_transaction(self, transaction: dict) -> (bool, str, Optional[dict]):
        tx = self.normalize_transaction(transaction)
        is_valid, message = self.verify_transaction(tx)
        if not is_valid:
            self.metrics["transactions_rejected"] += 1
            return False, message, None

        tx["tx_id"] = hashlib.sha256(canonical_json(tx)).hexdigest()[:16]
        tx["created_at"] = tx.get("created_at", time.time())
        self.pending_transactions.append(tx)
        self.metrics["transactions_accepted"] += 1
        return True, "Transaction added to pending pool", tx

    def mine_pending_transactions(self, miner_id: str) -> Optional[dict]:
        if not self.pending_transactions:
            return None

        last_block = self.get_last_block()
        block = {
            "index": len(self.chain) + 1,
            "timestamp": time.time(),
            "transactions": copy.deepcopy(self.pending_transactions),
            "previous_hash": last_block["hash"],
            "nonce": 0,
            "miner_id": miner_id,
            "difficulty": self.difficulty,
        }

        start_time = time.time()
        mined_block = self.proof_of_work(block)
        duration = time.time() - start_time
        mined_block["mining_time"] = duration

        self.chain.append(mined_block)
        self.pending_transactions = []
        self.save_chain()

        tx_count = len(mined_block["transactions"])
        throughput = tx_count / duration if duration else float(tx_count)
        self.metrics["blocks_mined"] += 1
        self.metrics["mining_times"].append(duration)
        self.metrics["throughput_history"].append(throughput)
        self.metrics["scalability_history"].append(
            {"node_count": len(self.nodes) + 1, "throughput": throughput, "mining_time": duration}
        )
        return mined_block

    def broadcast_block(self, block: dict) -> dict:
        results = []
        for node in sorted(self.nodes):
            start = time.time()
            try:
                response = requests.post(f"{node}/receive_block", json=block, timeout=3)
                elapsed_ms = (time.time() - start) * 1000
                self.metrics["network_delays_ms"].append(elapsed_ms)
                results.append(
                    {
                        "node": node,
                        "status_code": response.status_code,
                        "delay_ms": round(elapsed_ms, 2),
                        "message": response.json().get("message", "No message"),
                    }
                )
            except Exception as exc:
                results.append({"node": node, "status_code": 0, "delay_ms": None, "message": str(exc)})
        return {"broadcasts": results}

    def validate_block(self, block: dict, previous_block: dict, existing_hashes: Optional[set] = None) -> (bool, str):
        existing_hashes = existing_hashes or set()
        if block.get("previous_hash") != previous_block.get("hash"):
            return False, "Previous hash mismatch"
        if block.get("difficulty") != self.difficulty:
            return False, "Difficulty mismatch"
        if not str(block.get("hash", "")).startswith("0" * self.difficulty):
            return False, "Proof-of-work target not satisfied"
        if self.hash_block(block) != block.get("hash"):
            return False, "Block hash does not match contents"

        seen_in_block = set()
        for tx in block.get("transactions", []):
            is_valid, message = self.verify_transaction(tx, check_existing_chain=False)
            if not is_valid:
                return False, f"Invalid transaction in block: {message}"
            certificate_hash = tx.get("certificate_hash")
            if certificate_hash in seen_in_block:
                return False, "Duplicate certificate hash inside block"
            if certificate_hash in existing_hashes:
                return False, "Duplicate certificate hash already exists in chain"
            seen_in_block.add(certificate_hash)
        return True, "Block valid"

    def add_block(self, block: dict) -> (bool, str):
        existing_hashes = {tx.get("certificate_hash") for chain_block in self.chain for tx in chain_block.get("transactions", [])}
        is_valid, message = self.validate_block(block, self.get_last_block(), existing_hashes=existing_hashes)
        if not is_valid:
            self.metrics["invalid_block_rejections"] += 1
            return False, message

        self.chain.append(block)
        tx_ids = {tx.get("tx_id") for tx in block.get("transactions", [])}
        self.pending_transactions = [tx for tx in self.pending_transactions if tx.get("tx_id") not in tx_ids]
        self.save_chain()
        return True, "Block accepted"

    def is_valid_chain(self, chain: List[dict]) -> bool:
        if not chain:
            return False
        if chain[0].get("hash") != self.hash_block(chain[0]):
            return False

        existing_hashes = set()
        for block in chain:
            for tx in block.get("transactions", []):
                certificate_hash = tx.get("certificate_hash")
                if certificate_hash in existing_hashes:
                    return False
                existing_hashes.add(certificate_hash)

        existing_hashes.clear()
        for index in range(1, len(chain)):
            previous_block = chain[index - 1]
            current_block = chain[index]
            is_valid, _ = self.validate_block(current_block, previous_block, existing_hashes=existing_hashes)
            if not is_valid:
                return False
            for tx in current_block.get("transactions", []):
                existing_hashes.add(tx.get("certificate_hash"))
        return True

    def resolve_conflicts(self) -> bool:
        longest_valid_chain = None
        max_length = len(self.chain)

        for node in sorted(self.nodes):
            try:
                response = requests.get(f"{node}/chain/full", timeout=3)
            except Exception:
                continue
            if response.status_code != 200:
                continue
            payload = response.json()
            chain = payload.get("chain", [])
            length = payload.get("length", 0)
            if length > max_length and self.is_valid_chain(chain):
                max_length = length
                longest_valid_chain = chain

        self.metrics["consensus_events"] += 1
        if longest_valid_chain:
            self.chain = longest_valid_chain
            self.save_chain()
            return True
        return False

    def tamper_block(self, index: int) -> bool:
        if index < 0 or index >= len(self.chain):
            return False
        if not self.chain[index].get("transactions"):
            return False
        self.chain[index]["transactions"][0]["student_name"] = "TAMPERED_RECORD"
        self.metrics["tamper_events"] += 1
        self.save_chain()
        return True

    def build_invalid_block(self) -> dict:
        last_block = self.get_last_block()
        return {
            "index": len(self.chain) + 1,
            "timestamp": time.time(),
            "transactions": [],
            "previous_hash": "FAKE_PREVIOUS_HASH",
            "nonce": 0,
            "miner_id": "attacker",
            "difficulty": self.difficulty,
            "hash": "0000invalidblock",
        }

    def simulate_attack_51(self, malicious_sender_id: str, malicious_private_key: str, count: int = 2) -> dict:
        self.metrics["attack_simulations"] += 1
        mined_blocks = []
        public_key = self.participants.get(malicious_sender_id, {}).get("public_key")
        if not public_key:
            return {"message": "Malicious sender must be registered before attack simulation", "blocks": []}

        for offset in range(count):
            tx = {
                "student_name": f"Forged Student {offset + 1}",
                "student_id": f"FAKE-{int(time.time())}-{offset}",
                "degree": "Forged Degree",
                "year": "2099",
                "institution_id": malicious_sender_id,
                "sender_id": malicious_sender_id,
                "sender_public_key": public_key,
                "issued_at": time.time(),
                "metadata": {"attack": "51_percent_concept"},
            }
            tx["certificate_hash"] = generate_certificate_hash(
                tx["student_name"], tx["student_id"], tx["degree"], tx["year"], tx["institution_id"]
            )
            tx["signature"] = sign_data(malicious_private_key, tx)
            added, _, _ = self.add_transaction(tx)
            if added:
                block = self.mine_pending_transactions(miner_id=f"{malicious_sender_id}-miner")
                if block:
                    mined_blocks.append(block)

        return {
            "message": "Attack simulation mined an alternative longer chain candidate",
            "blocks": mined_blocks,
            "note": "This demonstrates the 51% attack concept: if an attacker controls majority mining power, the longest valid chain can win consensus.",
        }

    def metrics_summary(self) -> dict:
        mining_times = self.metrics["mining_times"]
        throughput_history = self.metrics["throughput_history"]
        delays = self.metrics["network_delays_ms"]
        return {
            **self.metrics,
            "node_id": self.node_id,
            "node_count": len(self.nodes) + 1,
            "chain_length": len(self.chain),
            "pending_transactions": len(self.pending_transactions),
            "average_block_creation_time": round(sum(mining_times) / len(mining_times), 4) if mining_times else 0,
            "average_throughput": round(sum(throughput_history) / len(throughput_history), 4) if throughput_history else 0,
            "average_network_delay_ms": round(sum(delays) / len(delays), 2) if delays else 0,
            "latest_scalability_snapshot": self.metrics["scalability_history"][-1] if self.metrics["scalability_history"] else None,
        }


app = FastAPI(title="Academic Certificate Blockchain")
blockchain: Optional[Blockchain] = None


@app.on_event("startup")
def startup_event() -> None:
    global blockchain
    node_id = os.environ.get("NODE_ID")
    if not node_id and "--port" in sys.argv:
        port_index = sys.argv.index("--port") + 1
        if port_index < len(sys.argv):
            node_id = sys.argv[port_index]
    if not node_id:
        node_id = "5000"
    blockchain = Blockchain(node_id=node_id)


class ParticipantCreateRequest(BaseModel):
    participant_id: str
    name: str
    role: str = Field(pattern="^(institution|employer|student|auditor)$")


class NodeRequest(BaseModel):
    node: str


class SignTransactionRequest(BaseModel):
    transaction: dict
    private_key: str


class TransactionRequest(BaseModel):
    student_name: str
    student_id: str
    degree: str
    year: str
    institution_id: str
    sender_id: str
    sender_public_key: str
    signature: str
    issued_at: Optional[float] = None
    metadata: dict = Field(default_factory=dict)


class MineRequest(BaseModel):
    miner_id: str = "default-miner"


class AttackRequest(BaseModel):
    sender_id: str
    private_key: str
    block_count: int = 2


class TamperRequest(BaseModel):
    index: int


@app.get("/")
def ui() -> FileResponse:
    return FileResponse(os.path.join(os.path.dirname(__file__), "ui", "index.html"))


@app.get("/assets/styles.css")
def ui_styles() -> FileResponse:
    return FileResponse(os.path.join(os.path.dirname(__file__), "ui", "styles.css"))


@app.get("/assets/app.js")
def ui_script() -> FileResponse:
    return FileResponse(os.path.join(os.path.dirname(__file__), "ui", "app.js"))


@app.get("/status")
def status() -> dict:
    return {
        "node_id": blockchain.node_id,
        "difficulty": blockchain.difficulty,
        "chain_length": len(blockchain.chain),
        "pending_transactions": len(blockchain.pending_transactions),
        "registered_nodes": sorted(blockchain.nodes),
    }


@app.post("/participants/create")
def create_participant(data: ParticipantCreateRequest) -> dict:
    participant = blockchain.create_participant(data.participant_id, data.name, data.role)
    return participant


@app.get("/participants")
def list_participants() -> dict:
    return {"participants": list(blockchain.participants.values())}


@app.post("/transactions/sign")
def sign_transaction(data: SignTransactionRequest) -> dict:
    transaction = blockchain.normalize_transaction(data.transaction)
    signature = sign_data(data.private_key, transaction)
    return {"signature": signature, "transaction": transaction}


@app.post("/transactions/certificate")
def add_transaction(data: TransactionRequest, response: Response) -> dict:
    success, message, tx = blockchain.add_transaction(data.model_dump())
    if not success:
        response.status_code = 400
    return {"message": message, "transaction": tx}


@app.get("/transactions/pending")
def pending_transactions() -> dict:
    return {"pending_transactions": blockchain.pending_transactions}


@app.post("/mine")
def mine(data: MineRequest) -> JSONResponse:
    block = blockchain.mine_pending_transactions(miner_id=data.miner_id)
    if not block:
        return JSONResponse({"message": "No pending transactions to mine"}, status_code=400)
    broadcast = blockchain.broadcast_block(block)
    return JSONResponse({"message": "Block mined", "block": block, **broadcast})


@app.post("/receive_block")
def receive_block(block: dict, response: Response) -> dict:
    added, message = blockchain.add_block(block)
    if not added:
        response.status_code = 400
    return {"message": message}


@app.post("/nodes/register")
def register_node(data: NodeRequest) -> dict:
    blockchain.register_node(data.node)
    return {"message": "Node registered", "nodes": sorted(blockchain.nodes)}


@app.get("/chain/full")
def chain_full() -> dict:
    return {"length": len(blockchain.chain), "chain": blockchain.chain}


@app.post("/consensus/resolve")
def resolve_consensus() -> dict:
    replaced = blockchain.resolve_conflicts()
    return {
        "message": "Chain replaced with longest valid chain" if replaced else "Current chain remains authoritative",
        "chain_length": len(blockchain.chain),
    }


@app.post("/simulate/invalid-block")
def simulate_invalid_block(response: Response) -> dict:
    invalid_block = blockchain.build_invalid_block()
    accepted, message = blockchain.add_block(invalid_block)
    if accepted:
        response.status_code = 500
        return {"message": "Invalid block unexpectedly accepted"}
    return {"message": "Invalid block rejected as expected", "reason": message}


@app.post("/simulate/tamper")
def simulate_tamper(data: TamperRequest, response: Response) -> dict:
    if not blockchain.tamper_block(data.index):
        response.status_code = 400
        return {"message": "Unable to tamper selected block"}
    return {"message": f"Block {data.index} tampered without re-mining"}


@app.post("/simulate/attack51")
def simulate_attack(data: AttackRequest) -> dict:
    return blockchain.simulate_attack_51(data.sender_id, data.private_key, data.block_count)


@app.get("/metrics")
def metrics() -> dict:
    return blockchain.metrics_summary()
