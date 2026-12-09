import pytest

from carbonreceipt.crypto import SigningKey
from carbonreceipt.tlog import (
    ConsistencyProof,
    InclusionProof,
    TransparencyLog,
    leaf_hash,
    node_hash,
    verify_consistency,
    verify_inclusion,
)


def reference_root(leaves: list[bytes]) -> bytes:
    """Textbook RFC 6962 root, kept separate from the implementation under test."""
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node_hash(reference_root(leaves[:k]), reference_root(leaves[k:]))


def filled_log(n: int) -> TransparencyLog:
    log = TransparencyLog("t")
    for i in range(n):
        log.append(f"entry-{i}".encode())
    return log


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33])
def test_root_matches_reference(n: int) -> None:
    log = filled_log(n)
    leaves = [leaf_hash(f"entry-{i}".encode()) for i in range(n)]
    assert log.root() == reference_root(leaves)


@pytest.mark.parametrize("n", [1, 2, 3, 5, 8, 13, 21, 34])
def test_inclusion_proofs_verify_for_every_leaf(n: int) -> None:
    log = filled_log(n)
    root = log.root()
    for i in range(n):
        proof = log.inclusion_proof(i)
        assert verify_inclusion(leaf_hash(f"entry-{i}".encode()), proof, root)
        assert not verify_inclusion(leaf_hash(b"other"), proof, root)


def test_inclusion_proof_against_earlier_tree_size() -> None:
    log = filled_log(12)
    proof = log.inclusion_proof(3, tree_size=7)
    assert verify_inclusion(leaf_hash(b"entry-3"), proof, log.root(7))
    assert not verify_inclusion(leaf_hash(b"entry-3"), proof, log.root())


@pytest.mark.parametrize("n", [2, 3, 4, 6, 8, 11, 16, 23])
def test_consistency_proofs_verify_for_every_prefix(n: int) -> None:
    log = filled_log(n)
    for first in range(1, n + 1):
        proof = log.consistency_proof(first, n)
        assert verify_consistency(log.root(first), log.root(n), proof), (first, n)


def test_consistency_fails_for_forked_history() -> None:
    honest = filled_log(6)
    forked = TransparencyLog("t")
    for i in range(6):
        forked.append(f"entry-{i}".encode() if i != 2 else b"rewritten")
    proof = honest.consistency_proof(3, 6)
    assert not verify_consistency(forked.root(3), honest.root(6), proof)


def test_signed_tree_head() -> None:
    log = filled_log(4)
    head = log.head()
    assert head.tree_size == 4
    assert head.root_hash == log.root().hex()
    assert head.verify_signature(log.verify_key)
    assert not head.verify_signature(SigningKey.generate().public)


def test_out_of_range_requests_raise() -> None:
    log = filled_log(3)
    with pytest.raises(IndexError):
        log.inclusion_proof(3)
    with pytest.raises(IndexError):
        log.consistency_proof(0, 3)
    with pytest.raises(IndexError):
        log.consistency_proof(2, 9)


def test_malformed_proof_hex_fails_instead_of_raising() -> None:
    log = filled_log(4)
    inclusion = log.inclusion_proof(1)
    bad_inclusion = InclusionProof(leaf_index=1, tree_size=4, path=["zz", *inclusion.path[1:]])
    assert not verify_inclusion(leaf_hash(b"entry-1"), bad_inclusion, log.root())
    bad_consistency = ConsistencyProof(first_size=3, second_size=4, path=["not hex"])
    assert not verify_consistency(log.root(3), log.root(), bad_consistency)
