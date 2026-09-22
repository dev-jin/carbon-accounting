from carbonreceipt.crypto import SignedModel, SigningKey, VerifyKey, canonical_json, sha256_hex


class Note(SignedModel):
    text: str
    count: int


def test_canonical_json_is_order_independent() -> None:
    assert canonical_json({"b": 1, "a": [1, {"z": 0, "y": 1}]}) == canonical_json(
        {"a": [1, {"y": 1, "z": 0}], "b": 1}
    )


def test_sha256_hex() -> None:
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_verify_key_round_trips_through_hex() -> None:
    key = SigningKey.generate()
    assert VerifyKey.from_hex(key.public.hex()) == key.public


def test_signed_model_verifies_and_detects_tampering() -> None:
    key = SigningKey.generate()
    note = Note(text="hello", count=1).signed_by(key)
    assert note.verify_signature(key.public)
    assert not note.model_copy(update={"count": 2}).verify_signature(key.public)
    assert not note.verify_signature(SigningKey.generate().public)


def test_unsigned_and_malformed_signatures_fail() -> None:
    key = SigningKey.generate()
    assert not Note(text="x", count=0).verify_signature(key.public)
    assert not Note(text="x", count=0, signature="zz").verify_signature(key.public)
