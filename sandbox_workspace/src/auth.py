"""Authentication token expiry check."""


def is_token_valid(expires_at: int, now: int) -> bool:
    return now < expires_at
