"""The custody use case: a transaction from the joint wallet is what gets signed."""
import pytest

from twoparty import ec_libsecp, ecdsa_pure, wallet
from twoparty.ec import SECP256K1, TOY


def test_wallet_id_is_a_hash_of_the_compressed_point():
    Q = SECP256K1.base_mul(12345)
    wid = wallet.wallet_id(SECP256K1, Q)
    assert wid.startswith(wallet.PREFIX) and len(wid) == 1 + 2 * wallet.ID_BYTES
    assert wallet.encode_point(SECP256K1, Q)[0] in (2, 3)
    assert len(wallet.encode_point(SECP256K1, Q)) == 33
    assert len(wallet.encode_point(TOY, TOY.base_mul(5))) == 3   # p = 349 fits in 2 bytes
    # Same id with libsecp256k1 as the curve, different id for another key
    assert wallet.wallet_id(ec_libsecp.LIBSECP, Q) == wid
    assert wallet.wallet_id(SECP256K1, SECP256K1.base_mul(12346)) != wid
    with pytest.raises(ValueError):
        wallet.encode_point(SECP256K1, None)


def test_transaction_text_is_fixed():
    Q = TOY.base_mul(7)
    text = wallet.message(TOY, Q, "wabc", "0.050")
    assert text == ('{"from":"' + wallet.wallet_id(TOY, Q) + '","to":"wabc","amount":"0.05 BTC"}')
    assert wallet.decode(text) == {"from": wallet.wallet_id(TOY, Q), "to": "wabc",
                                   "amount": "0.05 BTC"}
    assert wallet.decode("pay 1 BTC to Bob") is None
    assert wallet.decode('{"to": "x"}') is None
    assert "0.05 BTC from w" in wallet.describe(wallet.decode(text))
    assert wallet.message(TOY, Q, "x", "2").endswith('"amount":"2 BTC"}')


@pytest.mark.parametrize("bad", ["0", "-1", "abc", "0.000000001", "nan", ""])
def test_bad_amounts(bad):
    with pytest.raises(ValueError):
        wallet.parse_amount(bad)


def test_needs_a_recipient():
    with pytest.raises(ValueError):
        wallet.transaction("wfrom", "  ", "1")


def test_example_address_is_reproducible():
    assert wallet.example_address(TOY) == wallet.example_address(TOY)
    assert wallet.example_address(SECP256K1, "Carol") != wallet.example_address(SECP256K1, "Dave")


def test_transaction_signs_like_any_message():
    d = 98765
    Q = SECP256K1.base_mul(d)
    msg = wallet.message(SECP256K1, Q, wallet.example_address(SECP256K1), "0.05").encode()
    sig = ecdsa_pure.sign(SECP256K1, d, msg)
    assert ecdsa_pure.verify(SECP256K1, Q, msg, sig)
