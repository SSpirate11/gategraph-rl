from src.billing import compute_total


def test_compute_total() -> None:
    assert compute_total(100.0, 0.1) == 110.0
