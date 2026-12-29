"""
The Merkle Vault -- RFC 6962 (Certificate Transparency) Merkle tree server.

Endpoints:
  POST /reset   {run_id}              -> {ok: true}
  POST /append  {run_id, data}        -> {index, leaf_hash, root}
  GET  /proof?run_id=&index=          -> {leaf_hash, root, audit_path: [...]}
  GET  /attest?nonce=                 -> {proof}

Hashing (RFC 6962 section 2.1):
  leaf_hash = SHA-256(0x00 || utf8(data))
  node      = SHA-256(0x01 || left || right)
  empty log root = SHA-256(b"")
  split: a run of n leaves splits at k, the largest power of two strictly
         less than n (left subtree gets leaves [0:k], right gets [k:n]).

Storage is in-memory, keyed by run_id. Run with a single worker so the
in-memory state is consistent (see Dockerfile / CMD).
"""
import hashlib
import hmac
import os
import threading

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

app = FastAPI()

_lock = threading.Lock()
_logs: dict[str, list[bytes]] = {}  # run_id -> list of raw leaf data (bytes)


# ---------------------------------------------------------------------------
# RFC 6962 core hashing
# ---------------------------------------------------------------------------

def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def split_point(n: int) -> int:
    """Largest power of two strictly less than n."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(hashes: list[bytes]) -> bytes:
    """Merkle Tree Hash of a list of leaf hashes (RFC 6962 2.1)."""
    n = len(hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashes[0]
    k = split_point(n)
    left = mth(hashes[:k])
    right = mth(hashes[k:])
    return node_hash(left, right)


def audit_path(m: int, hashes: list[bytes]) -> list[bytes]:
    """RFC 6962 2.1.1 inclusion (audit) path for leaf index m."""
    n = len(hashes)
    if n <= 1:
        return []
    k = split_point(n)
    if m < k:
        path = audit_path(m, hashes[:k])
        path.append(mth(hashes[k:]))
        return path
    else:
        path = audit_path(m - k, hashes[k:])
        path.append(mth(hashes[:k]))
        return path


def leaf_hashes_for(run_id: str) -> list[bytes]:
    return [leaf_hash(d) for d in _logs.get(run_id, [])]


# ---------------------------------------------------------------------------
# API models
# ---------------------------------------------------------------------------

class ResetBody(BaseModel):
    run_id: str


class AppendBody(BaseModel):
    run_id: str
    data: str


@app.post("/reset")
def reset(body: ResetBody):
    with _lock:
        _logs[body.run_id] = []
    return {"ok": True}


@app.post("/append")
def append(body: AppendBody):
    with _lock:
        _logs.setdefault(body.run_id, [])
        data_bytes = body.data.encode("utf-8")
        _logs[body.run_id].append(data_bytes)
        hashes = leaf_hashes_for(body.run_id)
        index = len(hashes) - 1
        lh = hashes[index]
        root = mth(hashes)
    return {
        "index": index,
        "leaf_hash": lh.hex(),
        "root": root.hex(),
    }


@app.get("/proof")
def proof(run_id: str, index: int):
    with _lock:
        hashes = leaf_hashes_for(run_id)
        n = len(hashes)
        if index < 0 or index >= n:
            raise HTTPException(status_code=400, detail="index out of range")
        lh = hashes[index]
        root = mth(hashes)
        path = audit_path(index, hashes)
    return {
        "leaf_hash": lh.hex(),
        "root": root.hex(),
        "audit_path": [h.hex() for h in path],
    }


@app.get("/attest")
def attest(nonce: str):
    attest_key = os.environ.get("ATTEST_KEY", "")
    digest = hmac.new(attest_key.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256)
    return {"proof": digest.hexdigest()}


@app.get("/")
def root_health():
    return {"ok": True, "service": "merkle-vault"}
