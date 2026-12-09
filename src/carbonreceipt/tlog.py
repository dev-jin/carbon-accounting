"""An append-only Merkle transparency log with inclusion and consistency proofs.

Hashing and proof shapes follow RFC 6962 / RFC 9162 so that receipts could be
submitted to an existing certificate-transparency style log unchanged.
"""

from datetime import datetime

from pydantic import BaseModel

from carbonreceipt.attestation import now_utc
from carbonreceipt.crypto import SignedModel, SigningKey, sha256

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(data: bytes) -> bytes:
    return sha256(LEAF_PREFIX + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(NODE_PREFIX + left + right)


def _largest_power_of_two_below(n: int) -> int:
    return 1 << (n - 1).bit_length() - 1


def _root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return sha256(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = _largest_power_of_two_below(len(leaves))
    return node_hash(_root(leaves[:k]), _root(leaves[k:]))


def _inclusion_path(index: int, leaves: list[bytes]) -> list[bytes]:
    if len(leaves) <= 1:
        return []
    k = _largest_power_of_two_below(len(leaves))
    if index < k:
        return [*_inclusion_path(index, leaves[:k]), _root(leaves[k:])]
    return [*_inclusion_path(index - k, leaves[k:]), _root(leaves[:k])]


def _decode_path(path: list[str]) -> list[bytes] | None:
    """Decode a hex audit path from the wire; ``None`` if any entry is not valid hex."""
    try:
        return [bytes.fromhex(h) for h in path]
    except ValueError:
        return None


def _consistency_path(first: int, leaves: list[bytes], complete: bool) -> list[bytes]:
    if first == len(leaves):
        return [] if complete else [_root(leaves)]
    k = _largest_power_of_two_below(len(leaves))
    if first <= k:
        return [*_consistency_path(first, leaves[:k], complete), _root(leaves[k:])]
    return [*_consistency_path(first - k, leaves[k:], False), _root(leaves[:k])]


class TreeHead(SignedModel):
    log_id: str
    tree_size: int
    root_hash: str
    issued_at: datetime


class InclusionProof(BaseModel):
    leaf_index: int
    tree_size: int
    path: list[str]


class ConsistencyProof(BaseModel):
    first_size: int
    second_size: int
    path: list[str]


class TransparencyLog:
    def __init__(self, log_id: str, key: SigningKey | None = None) -> None:
        self.log_id = log_id
        self._key = key or SigningKey.generate()
        self.verify_key = self._key.public
        self._leaves: list[bytes] = []

    def __len__(self) -> int:
        return len(self._leaves)

    def append(self, data: bytes) -> int:
        self._leaves.append(leaf_hash(data))
        return len(self._leaves) - 1

    def root(self, tree_size: int | None = None) -> bytes:
        return _root(self._leaves[: self._size(tree_size)])

    def head(self, tree_size: int | None = None) -> TreeHead:
        size = self._size(tree_size)
        head = TreeHead(
            log_id=self.log_id, tree_size=size, root_hash=self.root(size).hex(), issued_at=now_utc()
        )
        return head.signed_by(self._key)

    def inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> InclusionProof:
        size = self._size(tree_size)
        if not 0 <= leaf_index < size:
            raise IndexError(f"leaf {leaf_index} is not in a tree of size {size}")
        path = _inclusion_path(leaf_index, self._leaves[:size])
        return InclusionProof(leaf_index=leaf_index, tree_size=size, path=[h.hex() for h in path])

    def consistency_proof(
        self, first_size: int, second_size: int | None = None
    ) -> ConsistencyProof:
        second = self._size(second_size)
        if not 0 < first_size <= second:
            raise IndexError(f"cannot prove consistency from {first_size} to {second}")
        path = _consistency_path(first_size, self._leaves[:second], True)
        return ConsistencyProof(
            first_size=first_size, second_size=second, path=[h.hex() for h in path]
        )

    def _size(self, tree_size: int | None) -> int:
        if tree_size is None:
            return len(self._leaves)
        if not 0 <= tree_size <= len(self._leaves):
            raise IndexError(f"tree size {tree_size} is not available")
        return tree_size


def verify_inclusion(leaf: bytes, proof: InclusionProof, root_hash: bytes) -> bool:
    """Recompute the root from a leaf hash and its audit path (RFC 9162 §2.1.3.2)."""
    path = _decode_path(proof.path)
    if path is None or proof.leaf_index >= proof.tree_size:
        return False
    fn, sn = proof.leaf_index, proof.tree_size - 1
    r = leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root_hash


def verify_consistency(first_root: bytes, second_root: bytes, proof: ConsistencyProof) -> bool:
    """Check that the second tree extends the first (RFC 9162 §2.1.4.2)."""
    first, second = proof.first_size, proof.second_size
    path = _decode_path(proof.path)
    if path is None:
        return False
    if first == second:
        return not path and first_root == second_root
    if not 0 < first < second or not path:
        return False
    if first & (first - 1) == 0:
        path = [first_root, *path]
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root
