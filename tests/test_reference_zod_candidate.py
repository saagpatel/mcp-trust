"""Offline checks for the future reference inputs and their adoption boundary."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

from mcp_trust import grade_refresh
from mcp_trust.dependency_boundary import validate_npm_lock

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "docker/refresh/locks/reference"


def test_future_reference_has_only_patched_zod() -> None:
    validate_npm_lock(REFERENCE / "package.json", REFERENCE / "package-lock.json")
    manifest = json.loads((REFERENCE / "package.json").read_text())
    packages = json.loads((REFERENCE / "package-lock.json").read_text())["packages"]
    dependencies = manifest["dependencies"]
    assert dependencies["@modelcontextprotocol/server-everything"] == "2.4.1"
    for archived in ("@modelcontextprotocol/server-github", "@modelcontextprotocol/server-gitlab"):
        assert archived not in dependencies
        assert not any(path.endswith("/" + archived) for path in packages)
    zod_versions = [
        package["version"] for path, package in packages.items() if path.endswith("/zod")
    ]
    assert zod_versions
    assert all(tuple(map(int, version.split("."))) >= (4, 6, 6) for version in zod_versions)


def test_future_inputs_cannot_inherit_historical_qualification() -> None:
    inputs = json.loads((ROOT / "docker/refresh/dependency-inputs.json").read_text())
    policy = json.loads((ROOT / "src/mcp_trust/catalog/refresh_policy.json").read_text())
    manifest = json.loads((REFERENCE / "package.json").read_text())
    reference = inputs["cohorts"]["reference"]
    assert reference["npm"] == manifest["dependencies"]
    assert reference["npm_overrides"] == manifest["overrides"]
    assert reference["image_reference"] == "mcp-trust-scan:reference-zod-v1"
    assert reference["image_reference"] not in policy["image_build_sources"]
    assert "mcp-trust-scan:corpus-2026-07-03" in policy["image_build_sources"]


def test_historical_artifact_cannot_prepare_the_new_reference() -> None:
    descriptor_path = "docker/refresh/artifact-manifests/reference/npm.json"
    descriptor_hash = sha256((ROOT / descriptor_path).read_bytes()).hexdigest()
    lock_hash = sha256((REFERENCE / "package-lock.json").read_bytes()).hexdigest()
    assert (
        grade_refresh._dependency_artifact(
            repo_root=ROOT,
            kind="npm",
            lock_sha256=f"sha256:{lock_hash}",
            value={"path": descriptor_path, "sha256": f"sha256:{descriptor_hash}"},
        )
        is None
    )
