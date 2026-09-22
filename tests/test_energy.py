import pytest

from carbonreceipt.energy import JOULES_PER_KWH, ApportionmentRule, apportion, grams_co2


def test_proportional_apportionment_sums_to_total() -> None:
    shares = apportion(10.0, [1, 3, 6], ApportionmentRule.PROPORTIONAL_TOKENS)
    assert shares == pytest.approx([1.0, 3.0, 6.0])


def test_equal_share() -> None:
    assert apportion(9.0, [1, 100, 5], ApportionmentRule.EQUAL_SHARE) == [3.0, 3.0, 3.0]


def test_zero_weights_fall_back_to_equal_share() -> None:
    assert apportion(4.0, [0, 0], ApportionmentRule.PROPORTIONAL_TOKENS) == [2.0, 2.0]


def test_empty_batch() -> None:
    assert apportion(4.0, [], ApportionmentRule.PROPORTIONAL_TOKENS) == []


def test_grams_co2_applies_overhead() -> None:
    assert grams_co2(JOULES_PER_KWH, 400.0) == pytest.approx(400.0)
    assert grams_co2(JOULES_PER_KWH, 400.0, overhead_factor=1.5) == pytest.approx(600.0)
