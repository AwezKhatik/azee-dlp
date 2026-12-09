from pathlib import Path
import runpy

acceptance = runpy.run_path(str(Path(__file__).resolve().parents[2] / 'scripts/benchmark_endpoint_sync.py'))['acceptance']


def report(**counts):
    return {'endpoints': 10, 'rounds': 1, 'counts': counts, 'latency_ms': {'p95': 100}}


def test_dropped_work_cannot_pass_even_with_low_latency():
    assert not acceptance(report(current=9, generator_queue_full=1))['passed']


def test_rollout_must_converge():
    assert not acceptance(report(current=9, stale=1))['passed']
    assert acceptance(report(current=9, stale=1, rollout_converged=1))['passed']


def test_latency_threshold_is_enforced():
    assert not acceptance(report(current=10), max_p95_ms=99)['passed']


def test_empty_run_cannot_pass():
    assert not acceptance(report())['passed']
