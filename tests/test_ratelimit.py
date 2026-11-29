"""Tests for the sliding-window rate limiter."""

import pytest

from jwks_server.ratelimit import RateLimiter

from .conftest import FakeClock


@pytest.fixture
def fake() -> FakeClock:
    return FakeClock(start=100.0)


def test_allows_up_to_the_limit_then_blocks(fake):
    limiter = RateLimiter(10, 1.0, clock=fake)
    assert all(limiter.allow("ip") for _ in range(10))
    assert not limiter.allow("ip")


def test_window_slides(fake):
    limiter = RateLimiter(2, 1.0, clock=fake)
    assert limiter.allow("ip")
    fake.now += 0.5
    assert limiter.allow("ip")
    assert not limiter.allow("ip")
    fake.now += 0.5  # the first request is now exactly one window old and drops out
    assert limiter.allow("ip")
    assert not limiter.allow("ip")


def test_rejected_requests_do_not_extend_the_block(fake):
    limiter = RateLimiter(1, 1.0, clock=fake)
    assert limiter.allow("ip")
    for _ in range(5):
        fake.now += 0.1
        assert not limiter.allow("ip")
    fake.now = 101.0  # one second after the only accepted request
    assert limiter.allow("ip")


def test_clients_are_limited_separately(fake):
    limiter = RateLimiter(1, 1.0, clock=fake)
    assert limiter.allow("a")
    assert limiter.allow("b")
    assert not limiter.allow("a")


def test_retry_after_rounds_window_up():
    assert RateLimiter(10, 1.0).retry_after_seconds == 1
    assert RateLimiter(10, 2.5).retry_after_seconds == 3


@pytest.mark.parametrize("limit, window", [(0, 1.0), (10, 0), (10, -1)])
def test_invalid_settings_are_rejected(limit, window):
    with pytest.raises(ValueError):
        RateLimiter(limit, window)
