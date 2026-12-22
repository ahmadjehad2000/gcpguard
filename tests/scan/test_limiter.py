import pytest
from world import FakeClock

from gcpguard.scan.limiter import CircuitOpen, Limiter


async def test_half_of_the_published_quota_is_never_exceeded() -> None:
    clock = FakeClock()
    limiter = Limiter({"cloudasset": 100}, clock)
    start, times = clock.now(), []
    for _ in range(200):
        await limiter.acquire("cloudasset", clock.sleep)
        times.append(clock.now() - start)
    for i, moment in enumerate(times):
        assert sum(1 for t in times[i:] if t < moment + 60) <= 50


async def test_a_rate_limit_halves_the_rate_and_pauses_the_whole_api() -> None:
    clock = FakeClock()
    limiter = Limiter({"cloudasset": 100}, clock)
    await limiter.acquire("cloudasset", clock.sleep)
    assert limiter.rate("cloudasset") == 50
    limiter.rate_limited("cloudasset", 40)
    assert limiter.rate("cloudasset") == 25
    before = clock.now()
    await limiter.acquire("cloudasset", clock.sleep)
    assert clock.now() - before >= 40


async def test_apis_do_not_slow_each_other_down() -> None:
    clock = FakeClock()
    limiter = Limiter({"cloudasset": 100, "run": 60}, clock)
    limiter.rate_limited("cloudasset", 500)
    before = clock.now()
    await limiter.acquire("run", clock.sleep)
    assert clock.now() == before


async def test_breaker_pauses_then_gives_up_on_a_dead_api() -> None:
    clock = FakeClock()
    limiter = Limiter({}, clock)
    for _ in range(Limiter.TRIP_AFTER):
        limiter.failed("run")
    before = clock.now()
    await limiter.acquire("run", clock.sleep)
    assert clock.now() - before >= 30
    with pytest.raises(CircuitOpen):
        for _ in range(200):
            await limiter.acquire("run", clock.sleep)
            limiter.failed("run")


async def test_one_success_closes_the_breaker() -> None:
    clock = FakeClock()
    limiter = Limiter({}, clock)
    for _ in range(50):
        for _ in range(Limiter.TRIP_AFTER - 1):
            limiter.failed("run")
        limiter.succeeded("run")
    before = clock.now()
    await limiter.acquire("run", clock.sleep)
    assert clock.now() - before < 30
