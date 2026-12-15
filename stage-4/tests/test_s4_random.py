"""Stage 4 on random but valid histories of the small fleet: late scans, amendments,
withdrawals, flags with `since`, acceptances and plans in any order. Live reads, reads of the
past (`as_of`) and of what was known (`known`) are held to the oracle; every plan is held to
R1-R4 by the plan model."""
from __future__ import annotations

import pytest

from driver4 import Driver
from s4 import Sc

pytestmark = pytest.mark.stage(4)


@pytest.mark.parametrize("seed", range(1, 9))
def test_a_random_history_of_plain_packages_reads_back_as_the_oracle_says(fleet, post, seed):
    sc = Sc(fleet, post)
    Driver(sc, seed).run(110)
    assert sc.oracle.highest > 5
    sc.agree_all(known=False)


@pytest.mark.parametrize("seed", range(21, 25))
def test_a_random_history_across_ecosystems_reads_back_as_the_oracle_says(fleet, post, seed):
    sc = Sc(fleet, post)
    Driver(sc, seed, ecosystems=("plain", "heron")).run(110)
    sc.agree_all(known=False)


def test_a_random_history_survives_a_kill_nine(fleet, post, restart):
    sc = Sc(fleet, post)
    driver = Driver(sc, 31).run(60)
    live = sc.rows(), sc.summary()
    past = [(day, sc.rows(as_of=day), sc.rows(as_of=day, known=sc.oracle.highest))
            for day in range(0, sc.oracle.highest + 1, 3)]
    restart()
    assert (sc.rows(), sc.summary()) == live
    assert [(day, sc.rows(as_of=day), sc.rows(as_of=day, known=sc.oracle.highest))
            for day in range(0, sc.oracle.highest + 1, 3)] == past
    driver.run(40)                               # and goes on from where it was
    sc.agree_all(known=False)
