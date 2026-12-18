from __future__ import annotations

import string

import pytest
from cryptography.exceptions import InvalidTag

from app.services.encryption_service import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    decrypt_record,
    derive_kek,
    discard_key,
    encrypt_record,
    generate_kdf_salt,
    generate_vault_key,
    get_default_kdf_params_json,
    get_key,
    hash_password,
    store_key,
    unwrap_vault_key,
    verify_password,
    wrap_vault_key,
)
from app.services.password_service import (
    DIGIT_CHARS,
    LOWERCASE_CHARS,
    SPECIAL_CHARS,
    UPPERCASE_CHARS,
    generate_password,
)


def test_argon2id_password_hash_and_verify():
    pw = "CorrectHorseBatteryStaple!2026"
    pw_hash = hash_password(pw)
    assert pw_hash.startswith("$argon2id$")
    assert f"m={ARGON2_MEMORY_COST},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}" in pw_hash
    assert verify_password(pw, pw_hash) is True
    assert verify_password("WrongPassword!2026", pw_hash) is False


def test_kek_derivation_distinct_salts():
    pw = "MasterPassword#12345"
    salt1 = generate_kdf_salt()
    salt2 = generate_kdf_salt()
    assert len(salt1) == 16
    assert salt1 != salt2

    params = get_default_kdf_params_json()
    kek1 = derive_kek(pw, salt1, params)
    kek2 = derive_kek(pw, salt2, params)
    assert len(kek1) == 32
    assert kek1 != kek2
    assert derive_kek(pw, salt1, params) == kek1


def test_key_wrap_unwrap_and_wrong_kek_rejected():
    kek = derive_kek("MasterPassword#12345", generate_kdf_salt())
    wrong_kek = derive_kek("OtherPassword#12345", generate_kdf_salt())
    vault_key = generate_vault_key()
    assert len(vault_key) == 32

    wrapped, nonce = wrap_vault_key(vault_key, kek)
    assert len(nonce) == 12
    assert unwrap_vault_key(wrapped, nonce, kek) == vault_key

    with pytest.raises(InvalidTag):
        unwrap_vault_key(wrapped, nonce, wrong_kek)


def test_aes_gcm_encrypt_decrypt_nonce_uniqueness_and_tamper_rejection():
    vault_key = generate_vault_key()
    record = {"name": "GitHub", "username": "alice@example.com", "password": "s3cr3t!Password"}

    ct1, nonce1 = encrypt_record(record, vault_key)
    ct2, nonce2 = encrypt_record(record, vault_key)

    assert nonce1 != nonce2
    assert ct1 != ct2
    assert decrypt_record(ct1, nonce1, vault_key) == record
    assert decrypt_record(ct2, nonce2, vault_key) == record

    # Tamper with ciphertext
    tampered = bytearray(ct1)
    tampered[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_record(bytes(tampered), nonce1, vault_key)


def test_in_memory_key_store_lifecycle():
    vk = generate_vault_key()
    store_key("sess-123", vk)
    assert get_key("sess-123") == vk
    discard_key("sess-123")
    assert get_key("sess-123") is None


def test_password_generator_rules():
    default_pw = generate_password()
    assert len(default_pw) == 16
    assert any(c in UPPERCASE_CHARS for c in default_pw)
    assert any(c in LOWERCASE_CHARS for c in default_pw)
    assert any(c in DIGIT_CHARS for c in default_pw)
    assert any(c in SPECIAL_CHARS for c in default_pw)

    min_pw = generate_password(length=8, use_upper=True, use_lower=False, use_digits=True, use_special=False)
    assert len(min_pw) == 8
    assert any(c in UPPERCASE_CHARS for c in min_pw)
    assert any(c in DIGIT_CHARS for c in min_pw)
    assert all(c in (UPPERCASE_CHARS + DIGIT_CHARS) for c in min_pw)

    max_pw = generate_password(length=64)
    assert len(max_pw) == 64

    with pytest.raises(ValueError):
        generate_password(length=7)
    with pytest.raises(ValueError):
        generate_password(length=65)
    with pytest.raises(ValueError):
        generate_password(length=16, use_upper=False, use_lower=False, use_digits=False, use_special=False)
