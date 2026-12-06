from src.apps.workers.degradation import CircuitBreaker, CircuitState


def test_rejected_calls_do_not_postpone_the_recovery_probe(monkeypatch):
    now = [100.0]
    monkeypatch.setattr('time.time', lambda: now[0])
    breaker = CircuitBreaker('isolated-handler', failure_threshold=1, recovery_timeout=30)
    breaker.record_failure()
    for tick in range(1, 30):
        now[0] = 100.0 + tick
        assert not breaker.is_available()
        breaker.record_failure()
    now[0] = 131.0
    assert breaker.is_available()
    assert breaker.state == CircuitState.HALF_OPEN
    breaker.record_success()
    assert breaker.state == CircuitState.CLOSED
