#!/usr/bin/env python3
"""libcurl.dll -> system libcurl bridge (runtime/win32_curl.c).

tests/fixtures/curl_check.c calls each shim through the Win64 ABI against a
loopback HTTP/1.1 server: multi and blocking easy transfers, guest write/
header/xferinfo/progress/debug and share-lock callbacks, getinfo with LLP64
long results, the Win64 fd_set from curl_multi_fdset, and NULL-handle edge
cases."""

import os
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RT_DIR = os.path.join(REPO_ROOT, "runtime")
FIX_DIR = os.path.join(REPO_ROOT, "tests", "fixtures")


class TestWin32Curl(unittest.TestCase):
    def test_curl_check(self):
        with tempfile.TemporaryDirectory() as d:
            bin_path = os.path.join(d, "curl_check")
            r = subprocess.run(
                ["clang", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Wno-unused-parameter", f"-I{RT_DIR}",
                 os.path.join(FIX_DIR, "curl_check.c"), os.path.join(RT_DIR, "win32_curl.c"),
                 os.path.join(RT_DIR, "runtime64.c"), "-lcurl", "-lpthread", "-o", bin_path],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"clang failed:\n{r.stderr}")
            r2 = subprocess.run([bin_path], capture_output=True, text=True, timeout=120)
            self.assertEqual(r2.returncode, 0, f"curl_check failed:\n{r2.stdout}\n{r2.stderr}")
            self.assertIn("curl shim tests passed", r2.stdout)


if __name__ == "__main__":
    unittest.main()
