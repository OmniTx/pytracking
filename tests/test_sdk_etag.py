# SPDX-License-Identifier: Apache-2.0
"""ETag/304 revalidation tests for the browser SDK routes.

The SDK is a static public file (no per-tenant data), served with
``Cache-Control: public, max-age=3600``. A strong ETag over the exact
bytes lets an expired-cache revalidation answer 304 with no body
instead of resending the whole script. max-age must stay unchanged.
"""

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import passenger_wsgi  # noqa: E402

SDK_BYTES = (ROOT / "static" / "pytracking.js").read_bytes()
EXPECTED_ETAG = '"' + hashlib.sha256(SDK_BYTES).hexdigest() + '"'


class SdkEtagTests(unittest.TestCase):
    def setUp(self):
        self.client = passenger_wsgi.application.test_client()

    def test_get_serves_bytes_with_strong_etag_and_unchanged_cache_control(self):
        for path in ("/m/sdk.js", "/sdk.js"):
            with self.subTest(path=path):
                resp = self.client.get(path)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.data, SDK_BYTES)
                self.assertEqual(resp.headers.get("ETag"), EXPECTED_ETAG)
                self.assertEqual(
                    resp.headers.get("Cache-Control"), "public, max-age=3600")

    def test_if_none_match_exact_returns_304_without_body(self):
        resp = self.client.get(
            "/m/sdk.js", headers={"If-None-Match": EXPECTED_ETAG})
        self.assertEqual(resp.status_code, 304)
        self.assertEqual(resp.data, b"")
        self.assertEqual(resp.headers.get("ETag"), EXPECTED_ETAG)
        self.assertEqual(
            resp.headers.get("Cache-Control"), "public, max-age=3600")

    def test_if_none_match_weak_list_and_star_return_304(self):
        for value in ("W/" + EXPECTED_ETAG,
                      '"stale", ' + EXPECTED_ETAG,
                      "*"):
            with self.subTest(if_none_match=value):
                resp = self.client.get(
                    "/m/sdk.js", headers={"If-None-Match": value})
                self.assertEqual(resp.status_code, 304)
                self.assertEqual(resp.data, b"")

    def test_if_none_match_mismatch_returns_full_200(self):
        resp = self.client.get(
            "/m/sdk.js", headers={"If-None-Match": '"some-other-version"'})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.data, SDK_BYTES)

    def test_head_and_conditional_head(self):
        resp = self.client.head("/m/sdk.js")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("ETag"), EXPECTED_ETAG)
        self.assertEqual(
            resp.headers.get("Content-Length"), str(len(SDK_BYTES)))
        resp = self.client.head(
            "/m/sdk.js", headers={"If-None-Match": EXPECTED_ETAG})
        self.assertEqual(resp.status_code, 304)
        self.assertEqual(resp.data, b"")

    def test_non_get_head_methods_rejected(self):
        self.assertEqual(self.client.post("/m/sdk.js").status_code, 405)


if __name__ == "__main__":
    unittest.main()
