"""The version corpora agree with the organizer's reference order (no service needed)."""
from __future__ import annotations

import pytest

import eco
import world_2 as ref

pytestmark = pytest.mark.stage(2)


@pytest.mark.parametrize("ecosystem", eco.ECOSYSTEMS)
def test_chains_ascend_strictly(ecosystem):
    keys = [ref.order(ecosystem, v) for v in eco.ASCENDING[ecosystem]]
    assert all(a < b for a, b in zip(keys, keys[1:]))


@pytest.mark.parametrize("ecosystem", eco.ECOSYSTEMS)
def test_same_versions_are_equal(ecosystem):
    for a, b in eco.SAME[ecosystem]:
        assert ref.same(ecosystem, a, b), (a, b)


@pytest.mark.parametrize("ecosystem", eco.ECOSYSTEMS)
def test_valid_and_invalid_texts(ecosystem):
    for text in eco.VALID[ecosystem]:
        ref.order(ecosystem, text)
    for text in eco.INVALID[ecosystem]:
        with pytest.raises(ValueError):
            ref.order(ecosystem, text)
