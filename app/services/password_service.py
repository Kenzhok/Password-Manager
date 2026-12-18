from __future__ import annotations

import secrets
import string

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 64
DEFAULT_PASSWORD_LENGTH = 16

UPPERCASE_CHARS = string.ascii_uppercase
LOWERCASE_CHARS = string.ascii_lowercase
DIGIT_CHARS = string.digits
SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?/~`"

_CSPRNG = secrets.SystemRandom()


def generate_password(
    length: int = DEFAULT_PASSWORD_LENGTH,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_special: bool = True,
) -> str:
    """Generate a cryptographically secure random password.

    Guarantees at least one character from every selected character set
    and shuffles the resulting characters with SystemRandom.
    """
    if not isinstance(length, int) or length < MIN_PASSWORD_LENGTH or length > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}."
        )

    selected_sets: list[str] = []
    if use_upper:
        selected_sets.append(UPPERCASE_CHARS)
    if use_lower:
        selected_sets.append(LOWERCASE_CHARS)
    if use_digits:
        selected_sets.append(DIGIT_CHARS)
    if use_special:
        selected_sets.append(SPECIAL_CHARS)

    if not selected_sets:
        raise ValueError("At least one character set must be selected.")

    combined_pool = "".join(selected_sets)
    password_chars = [secrets.choice(char_set) for char_set in selected_sets]

    remaining = length - len(password_chars)
    for _ in range(remaining):
        password_chars.append(secrets.choice(combined_pool))

    _CSPRNG.shuffle(password_chars)
    return "".join(password_chars)
