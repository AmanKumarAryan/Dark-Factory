import pytest

from driver4 import Driver
from s4 import Sc

pytestmark = pytest.mark.stage(4)


@pytest.mark.parametrize("seed", range(100, 112))
def test_long_random_histories_match_the_oracle(fleet, post, seed):
    sc = Sc(fleet, post)
    ecosystems = ("plain",) if seed % 3 else ("plain", "heron")
    Driver(sc, seed, ecosystems=ecosystems, packages=("libz", "libq", "libr")).run(150, every=5)
    sc.agree_all(known=False)


@pytest.mark.parametrize("seed", [201, 202, 203])
def test_every_as_of_and_known_pair_of_a_short_history(fleet, post, seed):
    sc = Sc(fleet, post)
    Driver(sc, seed, ecosystems=("plain", "heron")).run(45, every=9)
    sc.agree_all(known=True)


@pytest.mark.parametrize("seed", [301, 302])
def test_a_history_with_a_kill_nine_every_so_often(fleet, post, restart, seed):
    sc = Sc(fleet, post)
    driver = Driver(sc, seed)
    for _ in range(4):
        driver.run(25, every=5)
        restart()
        sc.agree()
        sc.agree(max(0, sc.oracle.highest - 3), sc.oracle.highest)
    sc.agree_all(known=False)
