"""Real implementations of pipeline stages using actual Nix tooling.

Activated when VULNIX_PATH environment variable is set.
"""

import json
import os
import re
import subprocess
from typing import Any

from interfaces import (
    DependencyMapperInterface,
    DerivationSourceInterface,
    VulnerabilityScannerInterface,
)


class DerivationResolutionError(Exception):
    """Raised when the store knows a deriver but its .drv is not in the store."""


class RealDerivationSource(DerivationSourceInterface):
    """Uses `nix derivation show` to resolve target to derivation.

    Returns a dict mapping drv_path -> {"drv_path": str, "output_path": str}.
    """

    def show_derivation(self, target: str) -> dict[str, dict[str, Any]]:
        # `nix derivation show` is a nix-command subcommand, so ask for the
        # feature explicitly instead of relying on the host's /etc/nix/nix.conf.
        result = subprocess.run(
            [
                "nix",
                "--extra-experimental-features",
                "nix-command flakes",
                "derivation",
                "show",
                target,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0:
            return json.loads(result.stdout)["derivations"]

        # `nix derivation show` has to read the .drv file. The store database can
        # still name the deriver of a system copied from a build host, so ask the
        # database and report exactly what is missing.
        result = subprocess.run(
            ["nix-store", "-q", "--deriver", target],
            capture_output=True,
            text=True,
            check=False,
        )
        drv_path = result.stdout.strip()
        if result.returncode != 0 or drv_path in ("", "unknown-deriver"):
            return {}
        if not os.path.exists(drv_path):
            raise DerivationResolutionError(
                f"{target} has no derivation in the store. "
                f"Copy it from the build host: nix copy --to ssh://<host> {drv_path}"
            )
        return {os.path.basename(drv_path): {"drv_path": drv_path, "output_path": target}}


class RealVulnerabilityScanner(VulnerabilityScannerInterface):
    """Uses vulnix to scan for vulnerabilities."""

    def scan_vulnerabilities(self, target: str) -> list[dict[str, Any]]:
        vulnix_path = os.environ.get("VULNIX_PATH", "")
        if not vulnix_path:
            return []
        # `-C` makes vulnix examine the runtime closure of the target instead of
        # the build-time requisites of its derivations. Without it, every compiler,
        # bootstrap toolchain and source tarball a store path was built from is
        # reported as vulnerable, even though the machine never runs it. Most of
        # what the default mode finds on a NixOS system is of that kind. A build
        # input is not a finding; what the system actually loads is.
        result = subprocess.run(
            [vulnix_path, "-j", "-C", target],
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return []


class RealDependencyMapper(DependencyMapperInterface):
    """Uses `nix why-depends` to trace dependency paths."""

    def why_depends(
        self, system_derivation: str, target_derivation: str
    ) -> str:
        # Ensure paths are absolute /nix/store paths
        if not system_derivation.startswith("/"):
            system_derivation = f"/nix/store/{system_derivation}"
        if not target_derivation.startswith("/"):
            target_derivation = f"/nix/store/{target_derivation}"
        result = subprocess.run(
            [
                "nix",
                "--extra-experimental-features",
                "nix-command flakes",
                "why-depends",
                system_derivation,
                target_derivation,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            return ""
        return re.sub(r'\x1b\[([0-9]{1,3}(;[0-9]{1,2};?)?)?[mGK]', '', result.stdout)
