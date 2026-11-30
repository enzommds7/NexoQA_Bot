"""Testes unitários do módulo engine.sanitizer."""

import unittest

from engine.sanitizer import mask_secret, sanitize_dict, sanitize_text


class TestSanitizer(unittest.TestCase):
    def test_redacts_pii_and_tokens(self) -> None:
        raw = (
            "User maria.silva@example.com CPF 123.456.789-00 tel (47) 99988-7766 "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
            "password=Segredo123 https://api.test/cb?id_token=abc123456"
        )
        cleaned = sanitize_text(raw)
        self.assertNotIn("maria.silva@example.com", cleaned)
        self.assertNotIn("123.456.789-00", cleaned)
        self.assertNotIn("99988-7766", cleaned)
        self.assertNotIn("Segredo123", cleaned)
        self.assertNotIn("abc123456", cleaned)
        self.assertNotIn("eyJhbGci", cleaned)
        self.assertIn("[EMAIL_REMOVIDO]", cleaned)
        self.assertIn("[CPF_REMOVIDO]", cleaned)
        self.assertIn("[TELEFONE_REMOVIDO]", cleaned)

    def test_preserves_package_name_and_paths(self) -> None:
        raw = r"Package br.univali.nexofuture.nexo_future_app at E:\dev\nexo-qa-bot\reports\run_1"
        self.assertEqual(sanitize_text(raw), raw)

    def test_sanitize_dict_recursive(self) -> None:
        payload = {"user": "joao@univali.br", "nested": ["token=mysecrettoken"]}
        cleaned = sanitize_dict(payload)
        self.assertEqual(cleaned["user"], "[EMAIL_REMOVIDO]")
        self.assertIn("[REDIGIDO]", cleaned["nested"][0])

    def test_mask_secret(self) -> None:
        fake_key = "AIza" + "0" * 31 + "ABCD"
        self.assertEqual(mask_secret(fake_key), "AIza00...ABCD")
        self.assertEqual(mask_secret("short"), "[REDIGIDO]")


if __name__ == "__main__":
    unittest.main()
