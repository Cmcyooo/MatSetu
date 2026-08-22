"""
Tests for Password Security & Argon2id Subsystem
"""

import pytest
from src.identity.security.password import PasswordService


def test_argon2id_hashing_and_verification():
    """Verify that password service generates valid Argon2id hashes that verify correctly."""
    service = PasswordService()
    plain = "TestPassword@2026!Sec"
    
    hash_str = service.hash_password(plain)
    assert hash_str.startswith("$argon2id$")
    assert "m=65536" in hash_str
    assert "t=3" in hash_str
    assert "p=4" in hash_str

    # Correct password succeeds
    assert service.verify_password(hash_str, plain) is True

    # Incorrect password fails
    assert service.verify_password(hash_str, "WrongPassword@2026!") is False
    assert service.verify_password(hash_str, "") is False
    assert service.verify_password(hash_str, "testpassword@2026!sec") is False  # Case sensitive


def test_password_hash_uniqueness():
    """Verify that two identical plaintext passwords produce different hashes due to unique salts."""
    service = PasswordService()
    plain = "SamePassword@2026!Sec"
    hash1 = service.hash_password(plain)
    hash2 = service.hash_password(plain)
    
    assert hash1 != hash2
    assert service.verify_password(hash1, plain) is True
    assert service.verify_password(hash2, plain) is True


def test_invalid_hash_verification():
    """Verify that malformed or garbage hash strings fail gracefully without crashing."""
    service = PasswordService()
    assert service.verify_password("invalid_hash_format", "TestPassword@2026!") is False
    assert service.verify_password("", "TestPassword@2026!") is False
