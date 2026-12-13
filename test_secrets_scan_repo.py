import os
import tempfile
import unittest

from secrets_scan_repo import (
    looks_like_placeholder,
    mask,
    scan,
    scan_line,
    shannon_entropy,
)


class EntropyTests(unittest.TestCase):
    def test_repeated_value_has_low_entropy(self):
        self.assertLess(shannon_entropy("aaaaaaaa"), 1.0)

    def test_mixed_value_has_high_entropy(self):
        self.assertGreater(shannon_entropy("Xq7#pL2!vR9$wZ4&"), 3.0)

    def test_empty_value(self):
        self.assertEqual(shannon_entropy(""), 0.0)


class PlaceholderTests(unittest.TestCase):
    def test_placeholder_words_ignored(self):
        for value in ("changeme123", "your_token_here", "<insert>", "example-value"):
            self.assertTrue(looks_like_placeholder(value), value)

    def test_low_variety_ignored(self):
        self.assertTrue(looks_like_placeholder("aaaaaaaaaa"))

    def test_real_looking_value_kept(self):
        self.assertFalse(looks_like_placeholder("Xq7#pL2!vR9$wZ4&"))


class MaskTests(unittest.TestCase):
    def test_short_value_masked(self):
        self.assertEqual(mask("abc"), "ab***")

    def test_long_value_keeps_only_edges(self):
        masked = mask("AKIAIOSFODNN7EXAMPLE")
        self.assertNotIn("IOSFODNN7EXAMPL", masked)
        self.assertTrue(masked.startswith("AKIA"))


class ScanLineTests(unittest.TestCase):
    def test_aws_access_key_detected(self):
        findings = scan_line('aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"',
                             "app.env", 3)
        types = [f["type"] for f in findings]
        self.assertIn("aws-access-key-id", types)

    def test_private_key_block_detected(self):
        findings = scan_line("-----BEGIN RSA PRIVATE KEY-----", "id_rsa", 1)
        self.assertEqual(findings[0]["type"], "private-key-block")

    def test_slack_token_detected(self):
        findings = scan_line("token = xoxb-1234567890-abcdefghij", "ci.yml", 7)
        self.assertIn("slack-token", [f["type"] for f in findings])

    def test_high_entropy_password_detected(self):
        findings = scan_line('password = "Xq7#pL2!vR9$wZ4&"', "conf.py", 12)
        self.assertIn("high-entropy-assignment", [f["type"] for f in findings])

    def test_placeholder_password_ignored(self):
        findings = scan_line('password = "changeme123"', "conf.py", 12)
        self.assertEqual(findings, [])

    def test_low_entropy_password_ignored(self):
        findings = scan_line('password = "aaaaaaaaaaaa"', "conf.py", 12)
        self.assertEqual(findings, [])

    def test_line_numbers_reported(self):
        findings = scan_line('api_key = "Zx8!qP2@vR7#wL4$"', "conf.py", 42)
        self.assertEqual(findings[0]["line"], 42)

    def test_preview_does_not_leak_full_secret(self):
        findings = scan_line('api_key = "Zx8!qP2@vR7#wL4$"', "conf.py", 1)
        self.assertNotIn("Zx8!qP2@vR7#wL4$", findings[0]["preview"])


class ScanTreeTests(unittest.TestCase):
    def test_scan_directory_finds_secret_and_counts_files(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "app.env"), "w", encoding="utf-8") as handle:
                handle.write('aws_secret_access_key = "Zx8!qP2@vR7#wL4$"\n')
            with open(os.path.join(folder, "clean.py"), "w", encoding="utf-8") as handle:
                handle.write("print('hello')\n")
            report = scan(folder)
        self.assertEqual(report["files_scanned"], 2)
        self.assertEqual(len(report["findings"]), 1)
        self.assertTrue(report["findings"][0]["file"].endswith("app.env"))

    def test_git_directory_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            git_dir = os.path.join(folder, ".git")
            os.makedirs(git_dir)
            with open(os.path.join(git_dir, "config"), "w", encoding="utf-8") as handle:
                handle.write('password = "Xq7#pL2!vR9$wZ4&"\n')
            report = scan(folder)
        self.assertEqual(report["findings"], [])

    def test_binary_extension_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "logo.png"), "w", encoding="utf-8") as handle:
                handle.write('password = "Xq7#pL2!vR9$wZ4&"\n')
            report = scan(folder)
        self.assertEqual(report["findings"], [])

    def test_clean_tree_has_no_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "readme.md"), "w", encoding="utf-8") as handle:
                handle.write("# notes\nnothing secret here\n")
            report = scan(folder)
        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()
