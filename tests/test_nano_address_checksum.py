"""nano_address_ok against published Nano (XNO) accounts and near-misses."""

from __future__ import annotations

import pytest

from vecshield.classify.checksums import nano_address_ok

GENESIS = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
BURN = "nano_1111111111111111111111111111111111111111111111111111hifc8npp"


@pytest.mark.parametrize("value", [GENESIS, BURN, "xrb_" + GENESIS[5:]])
def test_published_accounts_pass(value):
    assert nano_address_ok(value)


@pytest.mark.parametrize(
    "value",
    [
        GENESIS[:-1] + "4",  # checksum changed
        "nano_4" + GENESIS[6:],  # padding bits set
        GENESIS[:-1],  # one character short
        GENESIS[:-1] + "0",  # 0 is not in the alphabet
        "btc_" + GENESIS[5:],  # unknown prefix
        "",
    ],
)
def test_near_misses_fail(value):
    assert not nano_address_ok(value)


def test_every_single_character_change_is_caught():
    for i in range(6, len(GENESIS)):
        swapped = "1" if GENESIS[i] != "1" else "3"
        assert not nano_address_ok(GENESIS[:i] + swapped + GENESIS[i + 1 :]), i
