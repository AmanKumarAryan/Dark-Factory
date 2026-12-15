"""What was known stays still: once a request dated after `known` has been accepted, a read
with `known` never changes again, whatever is accepted later."""
import random

import pytest

from driver4 import Driver
from s4 import Sc

pytestmark = pytest.mark.stage(4)


def reads(sc, as_of, known):
    return sc.rows(as_of=as_of, known=known), sc.summary(as_of=as_of, known=known)


@pytest.mark.parametrize("seed", [401, 402, 403, 404])
def test_a_read_of_what_was_known_never_changes_once_a_later_day_has_begun(fleet, post, seed):
    sc = Sc(fleet, post)
    driver = Driver(sc, seed, ecosystems=("plain", "heron"))
    rng = random.Random(seed)
    frozen = {}
    for round_ in range(14):
        driver.run(9, every=100)
        top = sc.oracle.highest
        for known in range(top):                      # days before the highest: begun, so still
            for as_of in rng.sample(range(known + 1), min(2, known + 1)):
                if (as_of, known) not in frozen:
                    frozen[(as_of, known)] = reads(sc, as_of, known)
        for (as_of, known), seen in list(frozen.items()):
            assert reads(sc, as_of, known) == seen, (round_, as_of, known)
    assert frozen


@pytest.mark.parametrize("seed", [411, 412])
def test_known_equal_to_the_highest_day_is_the_present(fleet, post, seed):
    sc = Sc(fleet, post)
    driver = Driver(sc, seed)
    for _ in range(6):
        driver.run(12, every=100)
        top = sc.oracle.highest
        for as_of in {0, top // 2, top}:
            assert reads(sc, as_of, top) == (sc.rows(as_of=as_of), sc.summary(as_of=as_of))


@pytest.mark.parametrize("seed", [421, 422])
def test_the_present_is_the_last_day_as_it_ended(fleet, post, seed):
    sc = Sc(fleet, post)
    Driver(sc, seed, ecosystems=("plain", "heron")).run(80, every=100)
    top = sc.oracle.highest
    assert sc.rows(as_of=top) == sc.rows()
    assert sc.summary(as_of=top) == sc.summary()
    assert sc.deployment("d1", as_of=top) == sc.deployment("d1")
