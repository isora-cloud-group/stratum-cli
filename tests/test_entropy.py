"""
Unit tests for Stratum CLI Physical & Kernel Entropy Engine.
"""

import unittest
from stratum_cli.core.entropy import (
    SHELL_SAFE_ALPHABET,
    classify_geographic_region,
    generate_secure_secret_with_entropy,
    generate_secure_secrets_batch,
    harvest_real_entropy,
)


class TestEntropyEngine(unittest.TestCase):
    """Validates cryptographic randomness and shell-safety guarantees."""

    def test_shell_safe_alphabet_has_no_dangerous_chars(self):
        """Ensures alphabet contains no shell metacharacters like $, `, ", ', ;, &, |, <, >."""
        dangerous_chars = {'$', '`', '"', "'", ';', '&', '|', '<', '>', '\\', '(', ')', '*', '?', ' ', '\t', '\n'}
        alphabet_set = set(SHELL_SAFE_ALPHABET)
        intersection = alphabet_set.intersection(dangerous_chars)
        self.assertEqual(intersection, set(), f"Dangerous shell characters found in alphabet: {intersection}")

    def test_generate_secure_secret_default_length(self):
        """Tests single secret generation with default 32-character length."""
        secret, audit = generate_secure_secret_with_entropy(length=32, offline_mode=True)
        self.assertEqual(len(secret), 32)
        self.assertIn("total_raw_entropy_bytes", audit)
        self.assertGreater(audit["total_raw_entropy_bytes"], 64)

    def test_generate_secure_secret_complexity(self):
        """Ensures generated secrets satisfy complexity: upper, lower, digits, symbols."""
        for _ in range(5):
            secret, _ = generate_secure_secret_with_entropy(length=24, offline_mode=True)
            self.assertTrue(any(c.islower() for c in secret), "Secret must contain lowercase letter")
            self.assertTrue(any(c.isupper() for c in secret), "Secret must contain uppercase letter")
            self.assertTrue(any(c.isdigit() for c in secret), "Secret must contain a digit")
            self.assertTrue(any(c in "-_" for c in secret), "Secret must contain shell-safe symbol (- or _)")

    def test_batch_secrets_generation_uniqueness(self):
        """Ensures a batch of 10 secrets generated together contains 10 distinct values."""
        secrets_list, audit = generate_secure_secrets_batch(length=32, count=10, offline_mode=True)
        self.assertEqual(len(secrets_list), 10)
        self.assertEqual(len(set(secrets_list)), 10, "All secrets in batch must be uniquely distinct")

    def test_minimum_secret_length_enforcement(self):
        """Requests for lengths smaller than 8 should be clamped to at least 8."""
        secret, _ = generate_secure_secret_with_entropy(length=4, offline_mode=True)
        self.assertGreaterEqual(len(secret), 8)

    def test_geographic_classifier_deterministic_ranges(self):
        """Tests offline geographic classifier coordinates."""
        self.assertIn("Arctic", classify_geographic_region(75.0, 0.0))
        self.assertIn("Antarctic", classify_geographic_region(-70.0, 0.0))
        self.assertEqual(classify_geographic_region(5.0, -74.0), "South America")


if __name__ == "__main__":
    unittest.main()
