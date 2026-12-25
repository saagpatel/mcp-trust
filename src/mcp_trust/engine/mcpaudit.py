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
``EngineResult`` (``RiskSummary`` + ``Finding`` list). Only a scan that read
everything is a result: any connection status but "connected", and any tool the
analyzer did not read to its end, raises ``ScanError`` instead.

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


_MAX_SCHEMA_VALUES = 10_000
_MAX_SCHEMA_DEPTH = 64
_MAX_REFERENCE_CHARS = 2_048
# "#" or "#/" with plain names. Escapes ("%", "~") are left out on purpose.
_PLAIN_REFERENCE = re.compile(r"#(?:/[A-Za-z0-9_$.-]+)*")
_LIST_POSITION = re.compile(r"0|[1-9][0-9]*")

# What a schema keyword holds: data, schemas by name, a list of schemas, or one schema.
_DATA_KEYWORDS = frozenset({"default", "examples", "const", "enum"})
_MAP_KEYWORDS = frozenset(
    {"properties", "patternProperties", "dependentSchemas", "dependencies", "$defs", "definitions"}
)
_LIST_KEYWORDS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
_ONE_KEYWORDS = frozenset(
    {"additionalItems", "additionalProperties", "contains", "contentSchema", "else", "if", "items"}
    | {"not", "propertyNames", "then", "unevaluatedItems", "unevaluatedProperties"}
)
# The analyzer of mcp-audits never enters these.
_UNREAD_KEYWORDS = frozenset({"additionalItems", "contentSchema", "dependencies", "propertyNames"})
# Their keys are names of fields. The analyzer reads such keys only under "properties".
_NAMING_KEYWORDS = frozenset({"dependentSchemas", "dependentRequired", "dependencies"})
# Patterns that name nothing: some generators write them for a map with any key.
_ANY_NAME = frozenset({"^(.*)$", "^.*$", ".*"})


def _held(place: str, key: object, value: object) -> str:
    """What *value* is, under *key* of a "schema", "map", "list", "data" or "other" place."""
    if place in ("map", "list"):
        return "schema"
    if place != "schema":
        return place
    if key in _DATA_KEYWORDS:
        return "data"
    if key in _MAP_KEYWORDS:
        return "map"
    if key in _LIST_KEYWORDS or (key == "items" and isinstance(value, list)):
        return "list"
    return "schema" if key in _ONE_KEYWORDS else "other"


def _reference_target(schema: dict[str, object], reference: object) -> dict[str, object] | None:
    """The schema inside *schema* that *reference* leads to by a plain path, if any."""
    if not isinstance(reference, str) or len(reference) > _MAX_REFERENCE_CHARS:
        return None
    if _PLAIN_REFERENCE.fullmatch(reference) is None:
        return None
    target: object = schema
    place = "schema"
    for name in reference.split("/")[1:]:
        if isinstance(target, dict) and name in target:
            target = target[name]
        elif (
            isinstance(target, list) and _LIST_POSITION.fullmatch(name) and int(name) < len(target)
        ):
            target = target[int(name)]
        else:
            return None
        place = _held(place, name, target)
    return target if isinstance(target, dict) and place == "schema" else None


def unread_schema_parts(schema: dict[str, object] | None) -> list[str]:
    """Why *schema* may not have been read to its end; empty when nothing speaks for that.

    mcp-audits names a missing reference only under some keywords and skips others without
    a word, so this looks at every value. Only plain references count, and only in a schema
    with one base. The analyzer reads every text, but keys only under "properties": a field
    name that is a key elsewhere must appear there too. This can refuse schemas that are
    correct but unusual, and example data that contains "$ref": the safe side.
    """
    root = schema or {}
    unread: set[str] = set()
    has_reference = has_inner_base = False
    # Names of fields: those the analyzer reads, and keys it does not read.
    read_names: set[str] = set()
    other_names: set[str] = set()
    entered = {id(root)}
    # Value, depth, what it is, whether it is below a keyword that the analyzer skips, and
    # whether the analyzer gets here.
    left: list[tuple[object, int, str, bool, bool]] = [(root, 0, "schema", False, True)]
    seen = 0
    while left:
        value, depth, place, skipped, read = left.pop()
        if not isinstance(value, dict | list):
            continue
        seen += len(value)
        if depth > _MAX_SCHEMA_DEPTH or seen > _MAX_SCHEMA_VALUES:
            unread.add("schema_walk_limit")
            break
        children = value if isinstance(value, list) else list(value.values())
        # The wrong kind of container is not entered. Plain texts in it are still read.
        if (
            place in ("schema", "map", "list")
            and isinstance(value, list) != (place == "list")
            and any(isinstance(child, dict | list) for child in children)
        ):
            unread.add("malformed_schema")
        if isinstance(value, list):
            left.extend(
                (child, depth + 1, _held(place, 0, child), skipped, read) for child in children
            )
            continue
        # In a map a keyword is only a name, unless it holds a text as the keyword would.
        words = {k for k in value if place != "map" or isinstance(value[k], str)}
        if "$ref" in words:
            has_reference = True
            if place == "map":  # the analyzer does not follow one here
                unread.add("malformed_schema")
            target = _reference_target(root, value["$ref"])
            if target is None:
                unread.add("unresolved_reference")
            elif read and id(target) not in entered:
                entered.add(id(target))
                left.append((target, depth + 1, "schema", skipped, True))
        if not words.isdisjoint(("$dynamicRef", "$recursiveRef")):
            unread.add("unsupported_dynamic_reference")
        if skipped and not words.isdisjoint(("$ref", "properties")):
            unread.add("unread_keyword")
        # "id" with a text is the old spelling of "$id".
        if (
            depth
            and place != "data"
            and (
                not words.isdisjoint(("$id", "$anchor", "$dynamicAnchor"))
                or isinstance(value.get("id"), str)
            )
        ):
            has_inner_base = True
        if place == "data":
            other_names |= value.keys()
        for key, child in value.items():
            held = _held(place, key, child)
            below = skipped
            gets_there = read and held in ("schema", "map", "list")
            if place == "schema":
                below = skipped or key in _UNREAD_KEYWORDS
                gets_there = gets_there and key not in _UNREAD_KEYWORDS | {"$defs", "definitions"}
                if isinstance(child, dict):
                    if key == "properties" and read:
                        read_names |= child.keys()
                    elif key in _NAMING_KEYWORDS:
                        other_names |= child.keys()
                    elif key == "patternProperties" and not child.keys() <= _ANY_NAME:
                        unread.add("unread_name")
            left.append((child, depth + 1, held, below, gets_there))
    if not other_names <= read_names:
        unread.add("unread_name")
    if has_reference and has_inner_base:
        unread.add("reference_next_to_inner_base")
    return sorted(unread)


def _refuse_unread(source: ServerSource, reasons: list[str]) -> None:
    """Stop the scan if there is any reason to think that a tool was not read to its end."""
    if reasons:
        raise ScanError(
            f"Incomplete scan of {source.reference!r}: a tool was not read to its end "
            f"({', '.join(sorted(set(reasons)))}). What was not read could be dangerous."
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
                logger.warning("mcp-audits connect exceeded the outer deadline: %s", connect_error)
                raise ScanTimeoutError(
                    "Could not scan: configured connection timeout expired.",
                    hard_termination_evidence=(
                        "CONTAINER_ABSENCE_VERIFIED_AFTER_TIMEOUT"
                        if cleanup_evidence == "CONTAINER_ABSENCE_VERIFIED"
                        else "UNKNOWN"
                    ),
                ) from connect_error
            if isinstance(connect_error, DockerSandboxRuntimeReadbackError):
                failed_controls = connect_error.failed_controls
                diagnostic = (
                    "; failed controls: " + ", ".join(failed_controls) if failed_controls else ""
                )
                raise ScanError(
                    "Docker live runtime controls could not be attested"
                    f"{diagnostic}; refusing to return scan evidence."
                ) from connect_error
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
                "reference-server flow."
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
            from mcp_audit.agent_text import agent_visible_text  # noqa: PLC0415
            from mcp_audit.analyzer import PermissionAnalyzer  # noqa: PLC0415
            from mcp_audit.connector import ServerConnector  # noqa: PLC0415
            from mcp_audit.models import ClientType, ServerConfig, TransportType  # noqa: PLC0415
            from mcp_audit.scorer import RiskScorer  # noqa: PLC0415
        except ImportError as exc:
            raise ScanError(
                "mcp-audits is not installed. "
                "Run: pip install 'mcp-trust[engine]' to enable real scanning."
            ) from exc

        sandbox = self._resolve_sandbox(source)
        if not sandbox.available():
            raise ScanError(
                f"Sandbox {sandbox.name!r} is not available on this host "
                "(is docker installed and running?)."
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
                    "Docker could not establish a uniquely owned scan lifecycle."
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
            logger.warning("mcp-audits connect timed out for %r: %s", source.reference, exc)
            raise ScanTimeoutError(
                f"Could not scan {source.reference!r}: configured connection timeout expired."
            ) from exc
        except ScanError:
            raise
        except Exception as exc:
            logger.warning("mcp-audits connect failed for %r: %s", source.reference, exc)
            raise ScanError(f"Failed to connect to {source.reference!r}: {exc}") from exc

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
            raise ScanError(
                f"Could not scan {source.reference!r}: connection {status}. "
                "A trust grade requires a successful connection to enumerate tools."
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
            # The analyzer stops at fixed limits. It names a schema limit in
            # ``unread`` and a text limit in ``AgentText.incomplete``. It does not name
            # every missing reference, so the schemas are checked here as well.
            # One tool at a time, up to the first unread one: the extracted text of all
            # tools together can be much larger than the list itself.
            permissions = []
            for tool in audit.tools:
                text = agent_visible_text(tool)
                _refuse_unread(source, [*text.incomplete, *unread_schema_parts(tool.input_schema)])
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
            logger.warning("mcp-audits analyze/map failed for %r: %s", source.reference, exc)
            raise ScanError(
                f"mcp-audits returned an unexpected result shape while scanning "
                f"{source.reference!r}: {exc}. The installed mcp-audits version is "
                "likely incompatible with this registry build."
            ) from exc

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
