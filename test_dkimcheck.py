#!/usr/bin/env python3
"""Tests for dkimcheck. Run with: python3 -m unittest test_dkimcheck

The keys in this file are throwaway RSA and Ed25519 public keys generated with
openssl for the tests only. No private key is here and none of them ever signed
anything.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import dkimcheck

KEY_512 = "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBANQVrFFgYgHi29941Qdr4gwtiRmfgObtXxP/3R8Inwsh1Gh/t/n9L1vk+jTXUFy32D5ifbW13vnPMGie5NvFeSsCAwEAAQ=="
KEY_1024 = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDBTf32ZIKBVqjZSEO/2FJKdha2mE6mc0JybL/z3BMpcGlMrYmZU9lg+Kx9aZu7ZaKYYTLbYNjJK7hBeEqMfZ9oHIpzPAvYta4ej3ybu/iT45PNxVunHv4ktYto5lOeR+dgU4+kY8aZj+EdGyz2qXEfE+vsJLZhcXPhyvL0OesW4wIDAQAB"
KEY_2048 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyL9TlxYYYAWpX/reFnMOZ/iK4xFmItvyWqfj1TanB9PVXnYWKO0oCyeg3m9RecED6fp00RF8dN3qko3URLIe28FOEDhtIAjFpQ00tVhBKy/SKLL/jzh7nXTWECHE2fGbxyFtYqjx6ZjOmu+bFnQaxFxLul/J996oy/aV4vpjy/WM3D1LqELGMAzTB13QSmVrZNJm+NDoZUjEinuQTXDicVs6MKbvUCzibEpE4AFs4UigWRn8W9KVzM9dvV+v+ynqv2QPpdusPNn/AvSQOrhViRafNAXsGZv0g7bO9Mqv4OeN8taOLsT6uMkhwNCgTfgutaXQGLVpwXvfWXM2EtrZzQIDAQAB"
KEY_ED25519 = "BSDFl1IPqlUSXSxu5JpXP8eIgqqeX/GFS4a2uM7J+6k="


def codes(result):
    return [item["code"] for item in result["findings"]]


def severities(result):
    return {item["code"]: item["severity"] for item in result["findings"]}


class KeyRecordTests(unittest.TestCase):
    def test_2048_key_is_clean(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; p=" + KEY_2048)
        self.assertEqual(result["detail"]["key_bits"], 2048)
        self.assertEqual(result["findings"], [])

    def test_1024_key_warns(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; p=" + KEY_1024)
        self.assertEqual(result["detail"]["key_bits"], 1024)
        self.assertEqual(severities(result)["dkim.key-small"], dkimcheck.WARNING)

    def test_512_key_is_an_error(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; p=" + KEY_512)
        self.assertEqual(result["detail"]["key_bits"], 512)
        self.assertEqual(severities(result)["dkim.key-too-weak"], dkimcheck.ERROR)

    def test_ed25519_key(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=ed25519; p=" + KEY_ED25519)
        self.assertEqual(result["detail"]["key_bits"], 256)
        self.assertEqual(result["findings"], [])

    def test_testing_flag(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; t=y; p=" + KEY_2048)
        self.assertIn("dkim.testing-mode", codes(result))

    def test_strict_flag(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; t=s; p=" + KEY_2048)
        self.assertIn("dkim.strict", codes(result))

    def test_sha1_allowed(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; h=sha1:sha256; p=" + KEY_2048)
        self.assertIn("dkim.sha1-allowed", codes(result))

    def test_revoked_key(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; p=")
        self.assertIn("dkim.key-revoked", codes(result))
        self.assertEqual(severities(result)["dkim.key-revoked"], dkimcheck.NOTE)

    def test_missing_key(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa")
        self.assertIn("dkim.no-key", codes(result))

    def test_bad_base64(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; p=not*base64")
        self.assertIn("dkim.bad-base64", codes(result))

    def test_base64_that_is_not_der(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; p=aGVsbG8gd29ybGQ=")
        self.assertIn("dkim.bad-key-structure", codes(result))

    def test_wrong_version(self):
        result = dkimcheck.check_key_record("v=DKIM2; k=rsa; p=" + KEY_2048)
        self.assertIn("dkim.bad-version", codes(result))

    def test_missing_version_is_a_note(self):
        result = dkimcheck.check_key_record("k=rsa; p=" + KEY_2048)
        self.assertIn("dkim.no-version", codes(result))

    def test_unknown_tag(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; x=y; p=" + KEY_2048)
        self.assertIn("dkim.unknown-tag", codes(result))

    def test_malformed_chunk(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; p=" + KEY_2048 + "; junk")
        self.assertIn("dkim.malformed-tag", codes(result))

    def test_duplicate_tag(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; k=rsa; p=" + KEY_2048)
        self.assertIn("dkim.duplicate-tag", codes(result))

    def test_key_with_whitespace_inside_is_accepted(self):
        broken = KEY_2048[:40] + "\n" + KEY_2048[40:]
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; p=" + broken)
        self.assertEqual(result["detail"]["key_bits"], 2048)

    def test_granularity_note(self):
        result = dkimcheck.check_key_record("v=DKIM1; k=rsa; g=mail; p=" + KEY_2048)
        self.assertIn("dkim.granularity", codes(result))


class SignatureTests(unittest.TestCase):
    GOOD = ("v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=selector1; t=1767225600; "
            "h=from:to:subject:date; bh=abc123; b=def456")

    def test_good_signature(self):
        result = dkimcheck.check_signature(self.GOOD)
        self.assertEqual([item for item in result["findings"] if item["severity"] == dkimcheck.ERROR], [])

    def test_sha1_signature_warns(self):
        result = dkimcheck.check_signature(self.GOOD.replace("rsa-sha256", "rsa-sha1"))
        self.assertIn("dkim.signature-sha1", codes(result))

    def test_missing_body_hash(self):
        result = dkimcheck.check_signature(self.GOOD.replace("bh=abc123; ", ""))
        self.assertIn("dkim.signature-missing-bh", codes(result))

    def test_missing_timestamp_is_a_note(self):
        result = dkimcheck.check_signature(self.GOOD.replace("t=1767225600; ", ""))
        self.assertIn("dkim.signature-no-timestamp", codes(result))


class CliTests(unittest.TestCase):
    def test_record_mode_exit_zero(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = dkimcheck.main(["record", "v=DKIM1; k=rsa; p=" + KEY_2048])
        self.assertEqual(code, 0)
        self.assertIn("2048-bit key", buffer.getvalue())

    def test_weak_key_exits_one(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = dkimcheck.main(["record", "v=DKIM1; k=rsa; p=" + KEY_512])
        self.assertEqual(code, 1)
        self.assertIn("ERROR", buffer.getvalue())

    def test_json_output(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = dkimcheck.main(["record", "v=DKIM1; k=rsa; p=" + KEY_1024, "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["results"][0]["detail"]["key_bits"], 1024)

    def test_file_mode(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8")
        handle.write("# test keys\n")
        handle.write("record v=DKIM1; k=rsa; p=" + KEY_2048 + "\n")
        handle.write("record v=DKIM1; k=rsa; p=" + KEY_1024 + "\n")
        handle.write("signature " + SignatureTests.GOOD + "\n")
        handle.close()
        try:
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = dkimcheck.main(["file", handle.name])
            self.assertEqual(code, 0)
            text = buffer.getvalue()
            self.assertIn("2048-bit key", text)
            self.assertIn("1024-bit key", text)
            self.assertIn("DKIM signature", text)
        finally:
            os.unlink(handle.name)

    def test_missing_file_exits_two(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(dkimcheck.main(["file", "/nonexistent/records.txt"]), 2)

    def test_unknown_mode_exits_two(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(dkimcheck.main(["bogus", "x"]), 2)


if __name__ == "__main__":
    unittest.main()
