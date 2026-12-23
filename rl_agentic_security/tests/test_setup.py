"""Phase 1 smoke tests verifying Python version, layout, and package imports."""

from __future__ import annotations

import importlib
import sys
import unittest
from pathlib import Path


PACKAGE_ROOT = Path(__file__).resolve().parent.parent


class TestPhase1Setup(unittest.TestCase):
    """Verify baseline repository scaffolding and environment prerequisites."""

    def test_python_version_is_311_or_newer(self) -> None:
        self.assertGreaterEqual(
            sys.version_info[:2],
            (3, 11),
            "Python 3.11+ is required for rl_agentic_security.",
        )

    def test_expected_directories_exist(self) -> None:
        expected_dirs = ("config", "core", "benchmarks", "utils", "tests")
        for dirname in expected_dirs:
            path = PACKAGE_ROOT / dirname
            self.assertTrue(path.is_dir(), f"Missing directory: {path}")

    def test_expected_root_files_exist(self) -> None:
        for filename in ("README.md", "requirements.txt"):
            path = PACKAGE_ROOT / filename
            self.assertTrue(path.is_file(), f"Missing file: {path}")

    def test_packages_are_importable(self) -> None:
        if str(PACKAGE_ROOT) not in sys.path:
            sys.path.insert(0, str(PACKAGE_ROOT))
        for pkg_name in ("core", "benchmarks", "utils"):
            mod = importlib.import_module(pkg_name)
            self.assertIsNotNone(mod)
        core_mod = importlib.import_module("core")
        self.assertEqual(core_mod.__version__, "0.1.0")


if __name__ == "__main__":
    unittest.main()

