"""Tests for the real, nix-backed pipeline stages."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from core.real_scanner import (
    DerivationResolutionError,
    RealDependencyMapper,
    RealDerivationSource,
)
from core.scanner import ScanPipeline


NIX_SHOW_JSON = (
    '{"derivations": '
    '{"sysdrv000000000000000000000000000000-nixos-system-example-24.11.drv": {}}}'
)
DRV_PATH = "/nix/store/sysdrv000000000000000000000000000000-nixos-system-example-24.11.drv"
DRV_NAME = "sysdrv000000000000000000000000000000-nixos-system-example-24.11.drv"


def completed(returncode, stdout):
    """Build a stand-in for subprocess.CompletedProcess."""
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")


class TestRealDerivationSource(unittest.TestCase):
    def test_show_derivation_enables_nix_command(self):
        """The nix call asks for the nix-command feature explicitly."""
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            return completed(0, NIX_SHOW_JSON)

        with patch("core.real_scanner.subprocess.run", side_effect=fake_run):
            RealDerivationSource().show_derivation("/run/current-system")

        self.assertIn("--extra-experimental-features", calls[0])
        self.assertEqual(calls[0][2], "nix-command flakes")

    def test_show_derivation_returns_derivations(self):
        """`nix derivation show` output is returned as the derivations dict."""
        with patch("core.real_scanner.subprocess.run", return_value=completed(0, NIX_SHOW_JSON)):
            result = RealDerivationSource().show_derivation("/run/current-system")

        self.assertIn(DRV_NAME, result)

    def test_show_derivation_falls_back_to_nix_store(self):
        """A copied system has no readable .drv, so the store deriver is used."""

        def fake_run(command, **kwargs):
            if command[0] == "nix":
                return completed(1, "")
            return completed(0, DRV_PATH + "\n")

        with patch("core.real_scanner.subprocess.run", side_effect=fake_run), \
                patch("os.path.exists", return_value=True):
            result = RealDerivationSource().show_derivation("/run/current-system")

        self.assertEqual(
            result,
            {DRV_NAME: {"drv_path": DRV_PATH, "output_path": "/run/current-system"}},
        )

    def test_show_derivation_reports_a_missing_drv_file(self):
        """A known deriver with no .drv in the store is an actionable error."""

        def fake_run(command, **kwargs):
            if command[0] == "nix":
                return completed(1, "")
            return completed(0, DRV_PATH + "\n")

        with patch("core.real_scanner.subprocess.run", side_effect=fake_run), \
                patch("os.path.exists", return_value=False):
            with self.assertRaises(DerivationResolutionError) as raised:
                RealDerivationSource().show_derivation("/run/current-system")

        message = str(raised.exception)
        self.assertIn(DRV_PATH, message)
        self.assertIn("nix copy", message)

    def test_show_derivation_returns_empty_for_unknown_deriver(self):
        """`nix-store` answers `unknown-deriver` for a target it never built."""

        def fake_run(command, **kwargs):
            if command[0] == "nix":
                return completed(1, "")
            return completed(0, "unknown-deriver\n")

        with patch("core.real_scanner.subprocess.run", side_effect=fake_run):
            result = RealDerivationSource().show_derivation("/nix/store/somedrv.drv")

        self.assertEqual(result, {})


class TestRealDependencyMapper(unittest.TestCase):
    def test_why_depends_enables_nix_command(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            return completed(0, "")

        with patch("core.real_scanner.subprocess.run", side_effect=fake_run):
            RealDependencyMapper().why_depends(DRV_NAME, "vulndrv000000000000000000000000000000-vulnix-1.12.4.drv")

        self.assertIn("--extra-experimental-features", calls[0])
        self.assertEqual(calls[0][2], "nix-command flakes")


class TestScanPipelineDerivationError(unittest.TestCase):
    def test_missing_drv_message_replaces_the_generic_error(self):
        """The pipeline reports the copy hint instead of a bare 'no derivation'."""
        pipeline = ScanPipeline.default()

        def show_derivation(target):
            raise DerivationResolutionError("nix copy --to ssh://buildhost example.drv")

        pipeline.derivation_source.show_derivation = show_derivation
        result = pipeline.run_scan("/run/current-system")

        self.assertEqual(result["error"], "nix copy --to ssh://buildhost example.drv")


if __name__ == "__main__":
    unittest.main()
