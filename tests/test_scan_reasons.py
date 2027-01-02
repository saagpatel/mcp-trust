"""A failed or refused `scan` names a way that works, and never repeats foreign text."""

from __future__ import annotations

import html
import json
import re
import subprocess
import sys
import textwrap
from datetime import UTC, datetime
from importlib.resources import files
from types import ModuleType

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from mcp_trust import __version__
from mcp_trust.api.app import create_app
from mcp_trust.cli.main import app
from mcp_trust.core.models import Server, ServerSource, SourceKind
from mcp_trust.engine.base import ScanError, ScanTimeoutError
from mcp_trust.engine.mcpaudit import MCPAuditEngine
from mcp_trust.engine.sandbox import DockerSandbox, DockerSandboxRuntimeReadbackError
from mcp_trust.store.db import connect, init_schema
from mcp_trust.store.repository import ServerRepository

runner = CliRunner()
SECRET = "sentinel-secret"


@pytest.fixture()
def db(tmp_path) -> str:
    path = str(tmp_path / "r.db")
    assert runner.invoke(app, ["seed", "--db", path]).exit_code == 0
    return path


@pytest.fixture()
def fake_engine_package(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enough of mcp-audits for `scan` to get past its imports."""
    names = {
        "agent_text": ("TextField", "agent_visible_text"),
        "analyzer": ("PermissionAnalyzer",),
        "connector": ("ServerConnector",),
        "models": ("ClientType", "ServerConfig", "TransportType"),
        "scorer": ("RiskScorer",),
    }
    monkeypatch.setitem(sys.modules, "mcp_audit", ModuleType("mcp_audit"))
    for module, attributes in names.items():
        fake = ModuleType(f"mcp_audit.{module}")
        for attribute in attributes:
            setattr(fake, attribute, lambda *_args, **_kwargs: object())
        monkeypatch.setitem(sys.modules, f"mcp_audit.{module}", fake)


def real_scan(db: str, slug: str = "mcp-reference-time") -> str:
    result = runner.invoke(app, ["scan", slug, "--engine", "mcpaudit", "--db", db])
    assert result.exit_code == 1, result.output
    lines = [line for line in result.stderr.splitlines() if line.startswith("Error:")]
    assert len(lines) == 1
    return lines[0]


def test_a_missing_engine_says_what_to_install(db, monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "mcp_audit", None)
    assert "pip install 'mcp-trust[engine]'" in real_scan(db)


@pytest.mark.usefixtures("fake_engine_package")
def test_a_missing_sandbox_says_so(db, monkeypatch) -> None:
    monkeypatch.delenv("MCP_TRUST_SANDBOX", raising=False)
    line = real_scan(db)
    assert "MCP_TRUST_SANDBOX=docker" in line
    assert "image of your own" in line


@pytest.mark.usefixtures("fake_engine_package")
def test_a_missing_docker_command_says_so(db, monkeypatch) -> None:
    monkeypatch.setenv("MCP_TRUST_SANDBOX", "docker")
    monkeypatch.setattr(DockerSandbox, "available", lambda _self: False)
    assert "docker command was not found" in real_scan(db)


@pytest.mark.usefixtures("fake_engine_package")
def test_docker_that_does_not_create_the_container(db, monkeypatch) -> None:
    def refused(command, **_kwargs):  # noqa: ANN001, ANN202
        code = 1 if "create" in command else 0
        return subprocess.CompletedProcess(command, code, "", SECRET)

    monkeypatch.setenv("MCP_TRUST_SANDBOX", "docker")
    monkeypatch.setattr(DockerSandbox, "available", lambda _self: True)
    monkeypatch.setattr("mcp_trust.engine.mcpaudit.require_known_listing_method", lambda _c: None)
    source = ServerSource(kind=SourceKind.NPM, reference="@acme/server")
    with pytest.raises(ScanError) as caught:
        MCPAuditEngine(cleanup_runner=refused).scan(source)
    assert "could not create the container" in str(caught.value.reason)
    assert SECRET not in str(caught.value.reason)


def test_a_container_that_cannot_be_checked_names_what_the_image_needs() -> None:
    from mcp_trust.engine.mcpaudit import _unchecked_container  # noqa: PLC0415

    error = _unchecked_container(DockerSandboxRuntimeReadbackError(SECRET))
    assert isinstance(error, ScanError)
    assert "/opt/venv/bin/python" in str(error.reason)
    assert SECRET not in str(error.reason)


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        (ScanError(SECRET), "Error: scan failed."),
        (RuntimeError(SECRET), "Error: scan failed."),
        (ScanError(SECRET, reason="a fixed reason"), "Error: scan failed: a fixed reason."),
        (ScanTimeoutError(SECRET), "Error: scan failed: it took too long."),
    ],
)
def test_only_the_fixed_reason_is_shown(db, monkeypatch, error, shown) -> None:
    class Failing:
        def scan(self, _source):  # noqa: ANN001, ANN202
            raise error

    monkeypatch.setattr("mcp_trust.engine.factory.select_engine", lambda _name: Failing())
    assert real_scan(db) == shown


def test_the_refusal_names_no_way_that_fails(db) -> None:
    result = runner.invoke(app, ["scan", "mcp-reference-time", "--db", db], env={})
    text = " ".join(result.stderr.split())
    assert result.exit_code == 2
    assert text.startswith("No grade printed")
    for part in ("--made-up", "mcp-trust[engine]", "--engine mcpaudit", "an image of your own"):
        assert part in text
    assert "#real-scans" in text


def test_what_the_documents_say_about_the_built_in_servers() -> None:
    """If this fails, the README section "Real scans" and the change log are out of date."""
    seed = json.loads(
        (files("mcp_trust") / "catalog" / "seed_servers.json").read_text(encoding="utf-8")
    )
    sources = [entry["source"] for entry in seed]
    assert len(sources) == 31
    assert not any(source.get("trusted") for source in sources)
    assert all(source["kind"] in ("npm", "pypi") for source in sources)
    assert sum(1 for source in sources if source.get("sandbox_image")) == 16
    assert DockerSandbox.attestor_executable == "/opt/venv/bin/python"


def test_the_readme_example_for_a_server_of_ones_own(tmp_path, monkeypatch) -> None:
    from pathlib import Path  # noqa: PLC0415

    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Real scans", 1)[1].split("\n## ", 1)[0]
    code = re.search(r"```python\n(.*?)```", section, re.DOTALL)
    assert code is not None
    monkeypatch.chdir(tmp_path)
    exec(compile(textwrap.dedent(code[1]), "README", "exec"), {})  # noqa: S102 - our own documented example
    server = ServerRepository(connect("mcp-trust.db")).get("my-server")
    assert server is not None
    assert server.source.trusted


def page(client: TestClient, path: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", client.get(path).text)).split())


def test_imported_cards_are_not_called_stub_made(tmp_path, monkeypatch) -> None:
    db = str(tmp_path / "r.db")
    assert runner.invoke(app, ["import-cards", "--db", db]).exit_code == 0
    client = TestClient(create_app(conn=connect(db)))
    slug = "mathiaspaulenko-wavexis-mcp"
    for path in ("/", f"/ui/servers/{slug}"):
        text = page(client, path)
        assert "DEMO DATA" in text
        assert "generated by the deterministic stub" not in text
        assert "imported" in text
    detail = page(client, f"/ui/servers/{slug}")
    assert "stub path" not in detail
    assert "Trust Before Connect" in detail


def test_an_unscanned_row_shows_a_dash(tmp_path) -> None:
    conn = connect(str(tmp_path / "r.db"))
    init_schema(conn)
    ServerRepository(conn).upsert(
        Server(
            slug="x",
            name="X",
            source=ServerSource(kind=SourceKind.NPM, reference="x"),
            added_at=datetime.now(tz=UTC),
        )
    )
    text = TestClient(create_app(conn=conn)).get("/").text
    assert ">None<" not in text


def test_the_api_names_its_own_version(tmp_path) -> None:
    client = TestClient(create_app(conn=connect(str(tmp_path / "r.db"))))
    assert client.get("/openapi.json").json()["info"]["version"] == __version__
