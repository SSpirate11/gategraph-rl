from src.auth import is_token_valid


def test_token_valid_before_expiry() -> None:
    assert is_token_valid(expires_at=2000, now=1500) is True


def test_token_expired_at_boundary() -> None:
    assert is_token_valid(expires_at=2000, now=2000) is False
