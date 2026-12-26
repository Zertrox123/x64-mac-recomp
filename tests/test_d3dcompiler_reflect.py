#!/usr/bin/env python3
"""D3DCOMPILER_47 D3DReflect: builds DXBC blobs (RDEF, ISGN/OSGN, SHEX, STAT) in C and
checks the ID3D12ShaderReflection / ID3D11ShaderReflection objects runtime/d3dcompiler_reflect.c
returns for them. The COM vtables are called through a mock dynamic-thunk table."""

import os
import subprocess
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RT_DIR = os.path.join(REPO_ROOT, "runtime")
FIX_DIR = os.path.join(REPO_ROOT, "tests", "fixtures")


class TestD3DReflect(unittest.TestCase):
    def test_d3dreflect_check(self):
        with tempfile.TemporaryDirectory() as d:
            bin_path = os.path.join(d, "d3dreflect_check")
            r = subprocess.run(
                ["clang", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                 f"-I{RT_DIR}", os.path.join(FIX_DIR, "d3dreflect_check.c"),
                 os.path.join(RT_DIR, "d3dcompiler_reflect.c"), "-o", bin_path],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"clang failed:\n{r.stderr}")
            r2 = subprocess.run([bin_path], capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, f"d3dreflect_check failed:\n{r2.stdout}\n{r2.stderr}")
            self.assertIn("D3DREFLECT_CHECK PASS", r2.stdout)


if __name__ == "__main__":
    unittest.main()
