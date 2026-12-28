"""The use case: Alice and Bob jointly own one wallet (custody of digital assets).

The joint public key Q = Q1 + Q2 (protocol.setup_*) is the wallet. Every
transaction from it needs a signature under Q, and only Alice and Bob together
can make one. The demo and the lab therefore sign a small transaction text
instead of a free message:

    {"from":"<wallet id of Q>","to":"<wallet id of the recipient>","amount":"0.05 BTC"}

The protocol does not change: the text is hashed to e = SHA-256(text) mod n,
as any message (ecdsa_pure.message_hash).

Not Bitcoin, on purpose: the wallet id is our own short name for Q, the first
20 bytes of SHA-256 over the compressed point, in hex. A Bitcoin address would
use RIPEMD-160 and Base58Check or Bech32, and a Bitcoin transaction is a
binary structure with inputs and outputs, signed over its own hash. Nothing
here is sent to any network.
"""
import hashlib
import json
from decimal import Decimal, InvalidOperation

UNIT = "BTC"
ID_BYTES = 20
PREFIX = "w"


def _field_bytes(curve) -> int:
    """Length of one coordinate in bytes (32 on secp256k1, 2 on the toy curve)."""
    return (curve.p.bit_length() + 7) // 8


def encode_point(curve, Q) -> bytes:
    """Compressed form: 02 or 03 (y even or odd), then x with a fixed length."""
    if Q is None:
        raise ValueError("the point at infinity is no public key")
    x, y = Q
    return bytes([2 + (y & 1)]) + x.to_bytes(_field_bytes(curve), "big")


def wallet_id(curve, Q) -> str:
    """Short, public name of the wallet with public key Q (not a Bitcoin address)."""
    return PREFIX + hashlib.sha256(encode_point(curve, Q)).digest()[:ID_BYTES].hex()


def example_address(curve, name: str = "Carol") -> str:
    """Wallet id of a fixed example recipient: key name -> SHA-256 mod n, times G.

    Public and reproducible, so never a real key; only a plausible recipient.
    """
    k = int.from_bytes(hashlib.sha256(name.encode()).digest(), "big") % (curve.n - 1) + 1
    return wallet_id(curve, curve.base_mul(k))


def parse_amount(amount) -> Decimal:
    """A positive amount with at most 8 decimals (1 satoshi = 0.00000001 BTC)."""
    try:
        value = Decimal(str(amount).strip())
    except InvalidOperation as exc:
        raise ValueError(f"amount must be a number, not {amount!r}") from exc
    if not value.is_finite() or value <= 0:
        raise ValueError("amount must be positive")
    if value != value.quantize(Decimal("1e-8")):
        raise ValueError("amount has more than 8 decimals")
    return value


def transaction(sender: str, to: str, amount) -> dict:
    """The transaction as a dict, keys always in the same order."""
    to = (to or "").strip()
    if not to:
        raise ValueError("the transaction needs a recipient")
    value = parse_amount(amount)
    return {"from": sender, "to": to, "amount": f"{value.normalize():f} {UNIT}"}


def encode(tx: dict) -> str:
    """The exact text that gets signed: compact JSON, fixed key order."""
    return json.dumps({k: tx[k] for k in ("from", "to", "amount")}, separators=(",", ":"))


def decode(text: str) -> dict | None:
    """The transaction in a signed text, or None if the text is no transaction."""
    try:
        tx = json.loads(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(tx, dict) or set(tx) != {"from", "to", "amount"}:
        return None
    return tx


def message(curve, Q, to: str, amount) -> str:
    """Transaction text from the joint wallet Q to `to`: what Alice and Bob sign."""
    return encode(transaction(wallet_id(curve, Q), to, amount))


def describe(tx: dict) -> str:
    return f"{tx['amount']} from {tx['from']} to {tx['to']}"
