"""MCPAuditEngine — adapter wrapping the public ``mcp-audits`` PyPI package.

``mcp_audit`` is an optional dependency (``pip install 'mcp-trust[engine]'``).
This module imports it LAZILY inside ``scan`` so the rest of the registry
imports cleanly without ``mcp-audits`` installed.

The real ``mcp-audits`` scan is a pipeline, not a single function:

    connector = ServerConnector(timeout)
    audit     = await connector.connect(server_config)   # launches the server
    perms     = PermissionAnalyzer().analyze_server(audit.tools, incomplete_reasons=[...])
    risk      = RiskScorer().score_server(perms)          # -> RiskScore

This adapter drives that pipeline and maps the result onto our engine-agnostic
``EngineResult`` (``RiskSummary`` + ``Finding`` list). Only a
finished scan is a result: any connection status but "connected", and any limit
that the analyzer reports for a tool, raises ``ScanError`` instead.

SECURITY NOTE: connecting to an MCP server *launches the server process* (e.g.
``npx <pkg>``), which runs third-party code. Execution is isolated by a pluggable
``Sandbox`` (see ``engine.sandbox``): pass one to the constructor or set
``MCP_TRUST_SANDBOX=docker`` to run untrusted servers in a locked-down container.
The sandbox default is ``NoSandbox`` (passthrough), so this engine is FAIL-CLOSED:
scanning a source that is not marked ``trusted`` without an explicit sandbox raises
rather than launching third-party code on the host. Only a vetted reference server
(``ServerSource.trusted=True``) may be scanned on the host via ``NoSandbox``.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import logging
import math
import os
import re
import subprocess
import threading
import time
from collections.abc import Awaitable, Callable

from mcp_trust.core.models import (
    Finding,
    RiskSummary,
    ScanEvidence,
    ServerSource,
    Severity,
    SourceKind,
    ToolEvidence,
)
from mcp_trust.engine.base import EngineResult, ScanEngine, ScanError, ScanTimeoutError
from mcp_trust.engine.credentials import build_dummy_env
from mcp_trust.engine.sandbox import (
    SANDBOX_RUNTIME_READBACK_TIMEOUT_SECONDS,
    DockerSandbox,
    DockerSandboxCleanupError,
    DockerSandboxRuntimeReadbackError,
    Sandbox,
    select_sandbox,
)
from mcp_trust.engine.schema_names import unread_names

logger = logging.getLogger(__name__)

# Opt-in credentialed-sandboxed scan mode: inject non-functional dummy values for
# a server's required secret env keys so the cloud-API tier reaches tool
# enumeration. "none" (default) leaves env empty; "dummy" enables injection.
_CREDENTIALS_ENV = "MCP_TRUST_SCAN_CREDENTIALS"
_NPM_CONSOLE_SCRIPT_DIRECTORY = "/opt/npm/node_modules/.bin"
_NPM_CONSOLE_SCRIPT_INTERPRETER = "/usr/local/bin/node"
_BARE_NPM_CONSOLE_SCRIPT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
NPM_CONSOLE_SCRIPT_BINDINGS = {
    "@adeu/mcp-server": ("adeu-mcp-server", "dist/index.js"),
    "@discourse/mcp": ("discourse-mcp", "dist/index.js"),
    "@kage-core/kage-graph-mcp": ("kage-graph-mcp", "dist/index.js"),
    "@modelcontextprotocol/server-everything": ("mcp-server-everything", "dist/index.js"),
    "@modelcontextprotocol/server-filesystem": ("mcp-server-filesystem", "dist/index.js"),
    "@modelcontextprotocol/server-memory": ("mcp-server-memory", "dist/index.js"),
    "@modelcontextprotocol/server-sequential-thinking": (
        "mcp-server-sequential-thinking",
        "dist/index.js",
    ),
    "@pulsemcp/image-diff-mcp-server": ("image-diff-mcp-server", "build/index.js"),
    "@playwright/mcp": ("playwright-mcp", "cli.js"),
    "@swins/intent-engineering-mcp": ("intent-engineering-mcp", "build/index.js"),
    "@ui5/webcomponents-react-mcp": ("ui5-wcr-mcp", "dist/index.js"),
    "@nvidia-elements/cli": ("nve", "dist/index.js"),
    "mythsensus-mcp": ("mythsensus-mcp", "dist/index.js"),
    "raven-mcp": ("raven-mcp", "dist/index.js"),
    "redacta-mcp": ("redacta-mcp", "dist/index.js"),
    "chrome-devtools-mcp": (
        "chrome-devtools-mcp",
        "build/src/bin/chrome-devtools-mcp.js",
    ),
    "sovereign-ai-act-mcp": ("sovereign-ai-act-mcp", "index.js"),
}
NPM_PROCESS_TITLE_BINDINGS = {
    "chrome-devtools-mcp": "chrome-devtools-mcp",
}


def _credentials_mode() -> str:
    return os.environ.get(_CREDENTIALS_ENV, "none").lower()


def _apply_dummy_credentials(sandbox: Sandbox, source: ServerSource) -> None:
    """Inject dummy credentials for *source*'s env_keys when credentialed mode is on.

    Safety invariant: dummy credentials run ONLY inside the docker sandbox with
    network off. Injecting them while running untrusted code on the host, or with
    a reachable network (where a real-looking token could authenticate or
    exfiltrate), is refused. Remote (HTTP/SSE) sources connect over the live
    network outside the sandbox, so credentialed mode does not apply to them and
    is refused rather than silently producing a misleading "network-off" receipt.
    No-op when the mode is off or the server needs no credentials — but a reused
    sandbox is always reset first, so it never carries a prior scan's credentials
    into a later (possibly no-credential) scan.
    """
    # Reset any prior scan's dummy env up front. Without this, the early-return
    # paths below (mode off / no env_keys) would leave a reused sandbox emitting
    # the previous server's --env flags.
    if isinstance(sandbox, DockerSandbox):
        sandbox.env = {}
    if _credentials_mode() != "dummy" or not source.env_keys:
        return
    if source.kind == SourceKind.REMOTE:
        raise ScanError(
            "credentialed scan (MCP_TRUST_SCAN_CREDENTIALS=dummy) applies to sandboxed "
            "stdio servers only; a remote endpoint connects over the live network and "
            "no credentials are injected into the sandbox."
        )
    if not isinstance(sandbox, DockerSandbox):
        raise ScanError(
            "credentialed scan (MCP_TRUST_SCAN_CREDENTIALS=dummy) requires the docker "
            "sandbox; refusing to inject credentials while running on the host."
        )
    if sandbox.network != "none":
        raise ScanError(
            "credentialed scan requires network-off (MCP_TRUST_SANDBOX_NETWORK=none); "
            "refusing to inject credentials with a reachable network."
        )
    # Assign the fresh dummy env (the sandbox was reset above, so this never
    # accumulates across scans).
    sandbox.env = build_dummy_env(source.env_keys)


# Fallback if the installed version can't be read at runtime.
_FALLBACK_VERSION = "unknown"

# mcp-audits PermissionFinding has no per-finding severity (severity is implied by
# the scoring weights). We normalize confidence + category into our Severity:
# a high-confidence destructive/exfiltration permission is the disqualifying case.
_HIGH_CONFIDENCE = {"high", "llm"}
_CRITICAL_CATEGORIES = {"destructive", "exfiltration"}


def _run_sync[T](
    factory: Callable[[], Awaitable[T]],
    *,
    outer_timeout: float | None = None,
    runtime_probe: Callable[[], dict[str, object]] | None = None,
    attestation_release: threading.Event | None = None,
) -> tuple[T, dict[str, object] | None]:
    """Run an async coroutine to completion from sync code.

    Uses ``asyncio.run`` when no loop is active; if called from inside a running
    loop (e.g. an async web handler) it runs the coroutine on a worker thread
    with its own loop, so it never collides with the caller's loop.
    """
    if attestation_release is not None and runtime_probe is None:
        raise ValueError("attestation release requires a runtime probe")
    if outer_timeout is None:
        if runtime_probe is not None:
            raise ValueError("a runtime probe requires an outer deadline")
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(factory()), None

    box: dict[str, T] = {}
    err: dict[str, BaseException] = {}

    def worker() -> None:
        try:
            box["v"] = asyncio.run(factory())
        except BaseException as exc:  # Preserve cancellation and re-raise on the calling thread.
            err["e"] = exc

    thread = threading.Thread(target=worker, daemon=True)
    deadline = None if outer_timeout is None else time.monotonic() + outer_timeout
    thread.start()
    runtime_readback: dict[str, object] | None = None
    runtime_error: BaseException | None = None
    if runtime_probe is not None:
        try:
            runtime_readback = runtime_probe()
        except BaseException as exc:  # Preserve cancellation while releasing the attestation gate.
            runtime_error = exc
        finally:
            if attestation_release is not None:
                attestation_release.set()
    if runtime_error is not None:
        raise runtime_error
    remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
    thread.join(timeout=remaining)
    if thread.is_alive():
        raise TimeoutError("scan connector exceeded the repository outer deadline")
    if "e" in err:
        raise err["e"]
    return box["v"], runtime_readback


def _severity_for(category: str, confidence: str) -> Severity:
    cat = category.lower()
    conf = confidence.lower()
    if cat in _CRITICAL_CATEGORIES and conf in _HIGH_CONFIDENCE:
        return Severity.CRITICAL
    if conf in _HIGH_CONFIDENCE:
        return Severity.HIGH
    if conf == "medium":
        return Severity.MEDIUM
    return Severity.LOW


def _clamp(value: float) -> float:
    return max(0.0, min(10.0, float(value)))


def _schema_hash(schema: dict[str, object] | None) -> str | None:
    if not schema:
        return None
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _build_evidence(audit) -> ScanEvidence:  # noqa: ANN001 - mcp-audits runtime model
    tools = [
        ToolEvidence(
            name=str(tool.name),
            has_input_schema=bool(tool.input_schema),
            input_schema_sha256=_schema_hash(tool.input_schema),
            has_annotations=tool.annotations is not None,
        )
        for tool in audit.tools
    ]
    return ScanEvidence(
        tool_count=len(audit.tools),
        tools=tools,
        prompt_count=len(audit.prompts),
        resource_count=len(audit.resources),
    )


def launch_spec(source: ServerSource) -> tuple[str, list[str]]:
    """Resolve the exact in-container server argv without executing it."""
    if source.command:
        return source.command, list(source.args)
    if source.kind == SourceKind.NPM:
        return "npx", ["-y", source.reference, *source.args]
    if source.kind == SourceKind.PYPI:
        return "uvx", [source.reference, *source.args]
    if source.kind == SourceKind.BINARY:
        return source.reference, list(source.args)
    raise ScanError(
        f"Cannot infer a launch command for {source.reference!r} "
        f"(kind={source.kind}); set an explicit `command` on the source."
    )


def docker_launch_spec(source: ServerSource) -> tuple[str, list[str]]:
    """Resolve one PATH-independent PID 1 argv for the qualified Docker image.

    An explicit command on an npm source names the package's installed console
    script.  Invoking that shebang script directly changes PID 1 to Node and
    makes ``/proc/1/cmdline`` differ from the configured alias.  Launch Node
    explicitly against the image-qualified absolute ``.bin`` path instead.
    """
    command, args = launch_spec(source)
    if source.kind != SourceKind.NPM or source.command is None:
        return command, args
    binding = NPM_CONSOLE_SCRIPT_BINDINGS.get(source.reference)
    if binding is None:
        return command, args
    if binding[0] != command:
        raise ScanError("The npm source and console-script command are not qualified")
    if _BARE_NPM_CONSOLE_SCRIPT.fullmatch(command) is None:
        raise ScanError("An npm console-script command must be one bare executable name")
    return (
        _NPM_CONSOLE_SCRIPT_INTERPRETER,
        [f"{_NPM_CONSOLE_SCRIPT_DIRECTORY}/{command}", *args],
    )


def docker_process_title(source: ServerSource) -> str | None:
    """Return one reviewed npm process-title rewrite, if the package uses one."""
    if source.kind != SourceKind.NPM or source.command is None:
        return None
    binding = NPM_CONSOLE_SCRIPT_BINDINGS.get(source.reference)
    title = NPM_PROCESS_TITLE_BINDINGS.get(source.reference)
    if title is None:
        return None
    if binding is None or binding[0] != source.command or title != source.command:
        raise ScanError("The npm process-title binding is not qualified")
    return title


def repository_outer_timeout_seconds(connector_timeout: float) -> float:
    """Repository hard deadline including the bounded runtime probe."""
    return connector_timeout + max(1.0, min(5.0, connector_timeout * 0.1))


def _refuse_unread(source: ServerSource, reasons: list[str]) -> None:
    """Stop the scan if there is any reason to think that a tool was not read to its end."""
    if reasons:
        raise ScanError(
            f"Incomplete scan of {source.reference!r}: a tool was not read to its end "
            f"({', '.join(sorted(set(reasons)))}). What was not read could be dangerous."
        )


# How the error text of mcp-audits begins, and what is shown for it. The text itself is
# never shown: it can hold what the server wrote, paths and secrets.
_FAILURE_REASONS = (
    # MCP Python SDK 2 raises ConnectionClosedError, a subclass of MCPError; an error reply
    # with the same code from the server itself arrives as a plain MCPError.
    ("ConnectionClosedError: Connection closed", "the server closed the connection"),
    ("MCPError: Connection closed", "the server closed the connection"),
    ("MCPError: ", "the server answered with an error"),
    ("protocol_error: ", "the server broke the MCP protocol"),
    ("[Errno 2] ", "the command was not found"),
    ("TimeoutError: runtime attestation release", "the container inspection took too long"),
    ("TypeError: ", "the scanner reported a fault in its own code (TypeError)"),
    ("AttributeError: ", "the scanner reported a fault in its own code (AttributeError)"),
)


_UNKNOWN_FAILURE = "for a reason that is not on the known list"


def failure_reason(reported: object) -> str:
    """One fixed sentence part for the error text of mcp-audits."""
    if isinstance(reported, str):
        for beginning, reason in _FAILURE_REASONS:
            if reported.startswith(beginning):
                return reason
    return _UNKNOWN_FAILURE


def _unchecked_container(error: DockerSandboxRuntimeReadbackError) -> ScanError:
    """The refusal when the running container could not be checked from the inside."""
    failed = ", ".join(error.failed_controls)
    return ScanError(
        "Docker live runtime controls could not be attested"
        f"{'; failed controls: ' + failed if failed else ''}; refusing to return scan evidence.",
        reason="the container could not be checked; the image needs the server and Python at "
        "/opt/venv/bin/python, and the scan runs without network",
    )


# The parameters of ``ServerConnector._list_capabilities`` in mcp-audits 3.x and 4.0.
_LISTING_PARAMETERS = ("session", "server_name", "probe", "previous", "after_call", "capture")


def require_known_listing_method(connector: object) -> None:
    """Refuse a connector whose private listing method is not the one this adapter knows.

    A known parameter that is gone, or a new one without a default, means that the method
    was redesigned, so holding it open may no longer hold the session open. A new parameter
    with a default changes nothing for the calls known here, and the gate passes it on.
    """
    method = getattr(connector, "_list_capabilities", None)
    if not inspect.iscoroutinefunction(method):
        raise ScanError("mcp-audits connector lacks the required lifecycle hook")
    found = inspect.signature(method).parameters
    missing = [name for name in _LISTING_PARAMETERS if name not in found]
    new = [
        name
        for name, parameter in found.items()
        if name not in _LISTING_PARAMETERS and parameter.default is parameter.empty
    ]
    if missing or new:
        raise ScanError(
            "The installed mcp-audits lists tools through a method this adapter does not know "
            f"(missing: {', '.join(missing) or 'none'}; new: {', '.join(new) or 'none'}). "
            "No container was started."
        )


def gate_connector_teardown_for_runtime_attestation(
    connector: object,
    *,
    release: threading.Event,
    timeout: float,
) -> object:
    """Keep fast stdio sessions alive until Docker attestation completes.

    ``_list_capabilities`` is the one private part of mcp-audits in use. Its arguments
    are passed on as they come, because they differ between versions.
    """
    list_capabilities = getattr(connector, "_list_capabilities", None)
    if not callable(list_capabilities):
        raise ScanError("mcp-audits connector lacks the required lifecycle hook")

    async def gated_list_capabilities(*args: object, **kwargs: object) -> object:
        capabilities = await list_capabilities(*args, **kwargs)
        released = await asyncio.to_thread(release.wait, timeout)
        if not released:
            raise TimeoutError("runtime attestation release exceeded its bounded deadline")
        return capabilities

    connector._list_capabilities = gated_list_capabilities  # type: ignore[attr-defined]
    return connector


class MCPAuditEngine:
    """Scan engine backed by the public ``mcp-audits`` package.

    Raises ``ScanError`` if ``mcp-audits`` is not installed or a scan cannot
    complete (server unreachable, connection failed/timed out).
    """

    name: str = "mcpaudit"
    version: str = _FALLBACK_VERSION

    @staticmethod
    def outer_timeout_seconds(connector_timeout: float) -> float:
        """Repository hard deadline including the bounded runtime probe."""
        return repository_outer_timeout_seconds(connector_timeout)

    def __init__(
        self,
        timeout: float = 15.0,
        sandbox: Sandbox | None = None,
        *,
        cleanup_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("scan timeout must be one positive finite number")
        self._timeout = timeout
        # None → resolve from MCP_TRUST_SANDBOX at scan time (default: NoSandbox).
        self._sandbox = sandbox
        self._cleanup_runner = cleanup_runner

    def _connect_with_lifecycle(
        self,
        connector: object,
        cfg: object,
        sandbox: Sandbox,
        *,
        launches_process: bool,
        attestation_release: threading.Event | None = None,
    ) -> tuple[object, str | None, dict[str, object] | None]:
        """Connect within a bounded Docker lifecycle and verify cleanup."""
        connect_error: BaseException | None = None
        audit: object | None = None
        runtime_readback: dict[str, object] | None = None
        try:
            # The connector owns its configured protocol timeout. Docker scans
            # also get a repository-owned outer deadline so an uncooperative
            # coroutine or active-loop bridge cannot block the caller forever.
            outer_timeout = self.outer_timeout_seconds(self._timeout)
            audit, runtime_readback = _run_sync(
                lambda: connector.connect(cfg),  # type: ignore[attr-defined]
                outer_timeout=(
                    outer_timeout
                    if launches_process and isinstance(sandbox, DockerSandbox)
                    else None
                ),
                runtime_probe=(
                    lambda: sandbox.capture_runtime_readback(runner=self._cleanup_runner)
                )
                if launches_process and isinstance(sandbox, DockerSandbox)
                else None,
                attestation_release=attestation_release,
            )
        except BaseException as exc:  # Keep cleanup ahead of cancellation and system-exit re-raise.
            connect_error = exc

        cleanup_evidence: str | None = None
        if launches_process and isinstance(sandbox, DockerSandbox):
            try:
                cleanup_evidence = sandbox.cleanup_owned_container(runner=self._cleanup_runner)
            except DockerSandboxCleanupError as exc:
                raise ScanError(
                    "Docker scan cleanup could not prove the owned container absent; "
                    "refusing to return scan evidence."
                ) from exc

        if connect_error is not None:
            if isinstance(connect_error, (KeyboardInterrupt, SystemExit)):
                raise connect_error
            if isinstance(connect_error, TimeoutError):
                logger.warning(
                    "mcp-audits connect exceeded the outer deadline: %s",
                    type(connect_error).__name__,
                )
                raise ScanTimeoutError(
                    "Could not scan: configured connection timeout expired.",
                    hard_termination_evidence=(
                        "CONTAINER_ABSENCE_VERIFIED_AFTER_TIMEOUT"
                        if cleanup_evidence == "CONTAINER_ABSENCE_VERIFIED"
                        else "UNKNOWN"
                    ),
                ) from None
            if isinstance(connect_error, DockerSandboxRuntimeReadbackError):
                raise _unchecked_container(connect_error) from connect_error
            raise connect_error
        if audit is None:
            raise ScanError("mcp-audits returned no connection result")
        if launches_process and isinstance(sandbox, DockerSandbox) and runtime_readback is None:
            raise ScanError(
                "Docker live runtime controls were not attested; refusing to return scan evidence."
            )
        return audit, cleanup_evidence, runtime_readback

    def _resolve_sandbox(self, source: ServerSource) -> Sandbox:
        """Resolve the sandbox for one scan: injected > per-server image > env.

        Fail-closed for untrusted sources: a stdio source that launches a local
        process may only be scanned inside a sandbox. If resolution yields
        ``NoSandbox`` (the default when ``MCP_TRUST_SANDBOX`` is unset) it is
        allowed ONLY for a source explicitly marked ``trusted``; otherwise this
        raises rather than silently running third-party code on the host. Remote
        (HTTP) sources launch no local process, so the gate does not apply.
        """
        if self._sandbox is not None:
            sandbox = self._sandbox
        else:
            sandbox = select_sandbox(image=source.sandbox_image)
        launches_process = self._launches_local_process(source)
        # Key off the sandbox's declared isolation CAPABILITY, not its class, so
        # any passthrough (NoSandbox or a custom one) is caught. Absent/false
        # ``isolates`` is treated as non-isolating (fail-closed).
        if launches_process and not getattr(sandbox, "isolates", False) and not source.trusted:
            raise ScanError(
                f"Refusing to scan untrusted source {source.reference!r} without a "
                "sandbox: launching its process would run third-party code on the "
                "host with the host environment. Set MCP_TRUST_SANDBOX=docker to "
                "isolate it, or mark the source trusted for the vetted "
                "reference-server flow.",
                reason="this server would run unprotected on your computer; a real scan needs "
                "MCP_TRUST_SANDBOX=docker and an image of your own",
            )
        if (
            launches_process
            and getattr(sandbox, "isolates", False)
            and not isinstance(sandbox, DockerSandbox)
        ):
            raise ScanError(
                "Refusing an isolating sandbox without the repository-owned "
                "container lifecycle contract."
            )
        return sandbox

    def scan(self, source: ServerSource) -> EngineResult:
        """Run the ``mcp-audits`` pipeline against *source* and normalize results."""
        try:
            from mcp_audit.agent_text import TextField, agent_visible_text  # noqa: PLC0415
            from mcp_audit.analyzer import PermissionAnalyzer  # noqa: PLC0415
            from mcp_audit.connector import ServerConnector  # noqa: PLC0415
            from mcp_audit.models import ClientType, ServerConfig, TransportType  # noqa: PLC0415
            from mcp_audit.scorer import RiskScorer  # noqa: PLC0415
        except ImportError as exc:
            raise ScanError(
                "mcp-audits is not installed. "
                "Run: pip install 'mcp-trust[engine]' to enable real scanning.",
                reason="the real engine is missing; run pip install 'mcp-trust[engine]'",
            ) from exc

        sandbox = self._resolve_sandbox(source)
        if not sandbox.available():
            raise ScanError(
                f"Sandbox {sandbox.name!r} is not available on this host "
                "(is docker installed and running?).",
                reason="the docker command was not found",
            )
        _apply_dummy_credentials(sandbox, source)

        launches_process = self._launches_local_process(source)
        prepared_launch: tuple[str, list[str]] | None = None
        connector = ServerConnector(timeout=self._timeout)
        if launches_process and isinstance(sandbox, DockerSandbox):
            require_known_listing_method(connector)
            command, args = docker_launch_spec(source)
            try:
                prepared_launch = sandbox.prepare_owned_container(
                    command,
                    args,
                    allow_python_console_script=(
                        source.kind == SourceKind.PYPI and source.command is not None
                    ),
                    allowed_process_title=docker_process_title(source),
                    runner=self._cleanup_runner,
                )
            except DockerSandboxCleanupError as exc:
                raise ScanError(
                    "Docker could not establish a uniquely owned scan lifecycle.",
                    reason="Docker could not create the container; check that Docker is running "
                    "and that the image is on this computer",
                ) from exc
        try:
            cfg = self._build_config(
                source,
                ServerConfig,
                ClientType,
                TransportType,
                sandbox,
                launch_override=prepared_launch,
            )
        except BaseException:  # Preserve cancellation after cleaning up any prepared launch.
            if prepared_launch is not None:
                try:
                    sandbox.cleanup_owned_container(runner=self._cleanup_runner)
                except DockerSandboxCleanupError as exc:
                    raise ScanError(
                        "Docker scan configuration failed and cleanup could not prove "
                        "the owned container absent."
                    ) from exc
            raise

        attestation_release: threading.Event | None = None
        if launches_process and isinstance(sandbox, DockerSandbox):
            attestation_release = threading.Event()
            connector = gate_connector_teardown_for_runtime_attestation(
                connector,
                release=attestation_release,
                timeout=SANDBOX_RUNTIME_READBACK_TIMEOUT_SECONDS,
            )
        analyzer = PermissionAnalyzer()
        scorer = RiskScorer()

        try:
            audit, cleanup_evidence, runtime_readback = self._connect_with_lifecycle(
                connector,
                cfg,
                sandbox,
                launches_process=launches_process,
                attestation_release=attestation_release,
            )
        except ScanTimeoutError:
            raise
        except TimeoutError as exc:
            logger.warning(
                "mcp-audits connect timed out for %r: %s", source.reference, type(exc).__name__
            )
            raise ScanTimeoutError(
                f"Could not scan {source.reference!r}: configured connection timeout expired."
            ) from None
        except ScanError:
            raise
        except Exception as exc:
            # Only the type, and "from None": the text can hold private data.
            kind = type(exc).__name__
            logger.warning("mcp-audits connect failed for %r: %s", source.reference, kind)
            raise ScanError(f"Failed to connect to {source.reference!r}: {kind}") from None

        status = getattr(audit, "connection_status", None)
        if status == "timeout":
            raise ScanTimeoutError(
                f"Could not scan {source.reference!r}: connection timeout. "
                "A trust grade requires a successful connection to enumerate tools.",
                hard_termination_evidence=(
                    "CONTAINER_ABSENCE_VERIFIED_AFTER_TIMEOUT"
                    if cleanup_evidence == "CONTAINER_ABSENCE_VERIFIED"
                    else "UNKNOWN"
                ),
            )
        if status == "failed":
            why = failure_reason(getattr(audit, "connection_error", None))
            raise ScanError(
                f"Could not scan {source.reference!r}: connection failed, {why}. "
                "A trust grade requires a successful connection to enumerate tools.",
                reason=None if why == _UNKNOWN_FAILURE else why,
            )
        # "partial" means that a list was cut off. A status this code does not know is
        # not proof of a whole scan either.
        if status != "connected":
            raise ScanError(
                f"Incomplete scan of {source.reference!r}: connection status {status!r}. "
                "A trust grade requires the whole tool list."
            )

        # The analyze -> score -> map stretch reads mcp-audits objects by bare
        # attribute access, so an upstream field rename would otherwise surface
        # as a raw AttributeError mid-scan. Normalize any such drift into
        # ScanError — the registry's one engine-failure contract.
        try:
            # The analyzer stops at fixed limits. It names a schema limit in ``unread``
            # and a text limit in ``AgentText.incomplete``. One tool at a time, because the
            # extracted text of all tools can be much larger than the list itself.
            permissions = []
            for tool in audit.tools:
                text = agent_visible_text(tool)
                names, refused = unread_names(tool.input_schema)
                _refuse_unread(source, [*text.incomplete, *refused])
                # Each name the analyzer does not read itself counts once, like a property's.
                text.fields += [TextField(f"/unread_names/{name}", name) for name in names]
                unread: list[str] = []
                permissions += analyzer.analyze_server(
                    [tool], incomplete_reasons=unread, agent_texts=[text]
                )
                _refuse_unread(source, unread)
            risk_score = scorer.score_server(permissions)

            findings: list[Finding] = []
            by_severity: dict[Severity, int] = {}
            for perm in permissions:
                sev = _severity_for(str(perm.category), str(perm.confidence))
                findings.append(
                    Finding(
                        rule_id=perm.rule_id,
                        title=perm.title,
                        severity=sev,
                        category=str(perm.category),
                        detail="; ".join(perm.evidence),
                    )
                )
                by_severity[sev] = by_severity.get(sev, 0) + 1

            # annotation_coverage drives the transparency axis (0–1). Default to 0.0
            # when the audit doesn't report it, since absence of declared annotations
            # is exactly the low-transparency case we want to surface.
            coverage = float(getattr(audit, "annotation_coverage", 0.0) or 0.0)

            risk = RiskSummary(
                composite=_clamp(risk_score.composite),
                file_access=_clamp(risk_score.file_access),
                network_access=_clamp(risk_score.network_access),
                shell_execution=_clamp(risk_score.shell_execution),
                destructive=_clamp(risk_score.destructive),
                exfiltration=_clamp(risk_score.exfiltration),
                findings_by_severity=by_severity,
                annotation_coverage=max(0.0, min(1.0, coverage)),
            )
            evidence = _build_evidence(audit)
        except ScanError:  # an unread tool: keep its reason
            raise
        except Exception as exc:
            kind = type(exc).__name__
            logger.warning("mcp-audits analyze/map failed for %r: %s", source.reference, kind)
            raise ScanError(
                f"mcp-audits returned an unexpected result shape while scanning "
                f"{source.reference!r}: {kind}. The installed mcp-audits version is "
                "likely incompatible with this registry build."
            ) from None

        return EngineResult(
            engine_name=self.name,
            engine_version=self._installed_version(),
            risk=risk,
            findings=findings,
            evidence=evidence,
            # Record the image the scan actually ran in — the resolved sandbox's
            # own image (per-server pin > env default), not a later re-read of
            # ambient env. None for remote scans or non-isolating passthroughs.
            sandbox_image=getattr(sandbox, "image", None) if launches_process else None,
            sandbox_cleanup_evidence=(cleanup_evidence if launches_process else None),
            sandbox_runtime_readback=(runtime_readback if launches_process else None),
        )

    def _build_config(  # noqa: ANN001
        self,
        source,
        ServerConfig,
        ClientType,
        TransportType,
        sandbox,
        *,
        launch_override: tuple[str, list[str]] | None = None,
    ):
        """Translate a ``ServerSource`` into an mcp-audits ``ServerConfig``.

        For stdio servers the launch command is wrapped by *sandbox* so the
        untrusted server process runs isolated. Remote (HTTP) servers launch no
        local process, so the sandbox does not apply.
        """
        # config_path is a required provenance field in mcp-audits; the registry
        # is the source of this entry rather than a client config file.
        base = {
            "name": source.reference,
            "client": ClientType.CLAUDE_CODE,
            "config_path": "<mcp-trust-registry>",
            "env_keys": list(source.env_keys),
        }

        if not self._launches_local_process(source):
            return ServerConfig(**base, transport=TransportType.HTTP, url=source.reference)

        if launch_override is None:
            command, args = self._launch_spec(source)
            command, args = sandbox.wrap(command, args)
        else:
            command, args = launch_override
        return ServerConfig(**base, transport=TransportType.STDIO, command=command, args=args)

    @staticmethod
    def _launch_spec(source) -> tuple[str, list[str]]:  # noqa: ANN001
        """Resolve (command, args) for a stdio server. Explicit command wins."""
        return launch_spec(source)

    @staticmethod
    def _launches_local_process(source: ServerSource) -> bool:
        """Whether this source starts a local server process for mcp-audits."""
        return not (source.kind == SourceKind.REMOTE and not source.command)

    def _installed_version(self) -> str:
        try:
            import importlib.metadata  # noqa: PLC0415

            return importlib.metadata.version("mcp-audits")
        except Exception:  # noqa: BLE001 - version is best-effort metadata
            return _FALLBACK_VERSION


# Satisfy the Protocol at import time without mcp_audit present.
_: ScanEngine = MCPAuditEngine()  # type: ignore[assignment]
