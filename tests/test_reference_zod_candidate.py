"""Offline checks for the future reference inputs and their adoption boundary."""

from __future__ import annotations

import json
import tarfile
from hashlib import sha256
from io import BytesIO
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
    assert dependencies["@modelcontextprotocol/server-everything"] == "1.0.0"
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


def test_historical_artifact_cannot_prepare_the_new_reference(tmp_path: Path) -> None:
    bundle = tmp_path / "npm.tar"
    with tarfile.open(bundle, "w") as archive:
        info = tarfile.TarInfo("cache/example")
        info.size = 4
        archive.addfile(info, BytesIO(b"test"))
    historical_descriptor = json.loads(
        (ROOT / "docker/refresh/artifact-manifests/reference/npm.json").read_text()
    )
    old_hash = historical_descriptor["lock_sha256"]
    assert old_hash == "sha256:033698780c32b8fe660512e75a50adc9b77eed2721bfa1db0bd0786efd3d86af"
    new_hash = "sha256:" + sha256((REFERENCE / "package-lock.json").read_bytes()).hexdigest()
    descriptor = tmp_path / "npm.json"
    descriptor.write_text(
        json.dumps(
            {
                "schema": "McpTrustDependencyArtifactBundleV1",
                "kind": "npm",
                "registry_endpoints": ["https://registry.npmjs.org"],
                "lock_sha256": old_hash,
                "bundle_path": "npm.tar",
                "bundle_sha256": grade_refresh.digest_file(bundle),
                "prepared_at": "2026-01-01T00:00:00+00:00",
                "tool_versions": {"node": "v22.23.2"},
                "preparation_network_policy": "registry-client-allowlist-no-package-code",
                "package_code_executed": False,
                **grade_refresh.dependency_bundle_metadata(bundle),
            }
        )
    )
    value = {"path": "npm.json", "sha256": grade_refresh.digest_file(descriptor)}
    assert (
        grade_refresh._dependency_artifact(
            repo_root=tmp_path, kind="npm", lock_sha256=old_hash, value=value
        )
        is not None
    )
    assert (
        grade_refresh._dependency_artifact(
            repo_root=tmp_path, kind="npm", lock_sha256=new_hash, value=value
        )
        is None
    )
