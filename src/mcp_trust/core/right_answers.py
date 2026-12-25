"""Results of the correctness exam: which answers of a server were right.

This is separate from grading on purpose. Nothing here is an input to a danger grade,
a transparency level, a badge or the JSON API.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, fields
from datetime import UTC, date, datetime
from typing import Any

from mcp_trust.core.models import Server

_log = logging.getLogger(__name__)

# The public repository that holds the questions. The page links there.
REPOSITORY = "saagpatel/mcp-trust"
RESULTS_SCHEMA = "correctness-results/1"
MIN_ASKED = 10
# What a run must have taken over unchanged from the questions file.
_COPIED = ("tool", "arguments", "expected", "tolerance", "sources", "rule", "read")
# Every verdict that the runner counts in its totals.
_VERDICTS = ("right", "wrong", "thrown out", "no answer", "not tested")
_SLUG_VERSION = re.compile(r"-(\d+(?:-\d+)+(?:-(?:alpha|beta|rc)-\d+)?)$")


class RightAnswersError(ValueError):
    """A result that must not be published, said in one line."""


class OtherVersionError(RightAnswersError):
    """A result about another version of the server than the catalog has now."""


def questions_path(name: str) -> str:
    return f"correctness/questions/{name}.json"


@dataclass(frozen=True)
class RightAnswers:
    """One server version's published exam result. Questions are named by their ids."""

    slug: str
    registry: str
    package: str
    version: str
    date: str
    questions: str
    # The commit of the public repository that holds the questions as they were used.
    questions_commit: str
    right: int
    wrong: list[str]
    no_answer: list[str]
    thrown_out: int

    def __post_init__(self) -> None:
        for name in ("slug", "registry", "package", "version", "date", "questions"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise RightAnswersError(f"{name} is missing")
        if re.fullmatch(r"[a-z0-9-]+", self.questions) is None:
            raise RightAnswersError(f"{self.slug}: questions must name a questions file")
        commit = self.questions_commit
        if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40}", commit) is None:
            raise RightAnswersError(f"{self.slug}: questions_commit must be a full commit id")
        try:
            iso = date.fromisoformat(self.date).isoformat()
        except ValueError:
            iso = ""
        if iso != self.date:
            raise RightAnswersError(f"{self.slug}: date must be YYYY-MM-DD")
        for name in ("right", "thrown_out"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise RightAnswersError(f"{self.slug}: {name} must be a count")
        ids: list[Any] = []
        for name in ("wrong", "no_answer"):
            value = getattr(self, name)
            if not isinstance(value, list):
                raise RightAnswersError(f"{self.slug}: {name} must list question ids")
            ids += value
        if not all(isinstance(i, str) and i.strip() for i in ids) or len(set(ids)) != len(ids):
            raise RightAnswersError(f"{self.slug}: question ids are missing or repeated")
        if self.asked < MIN_ASKED:
            raise RightAnswersError(f"{self.slug}: fewer than {MIN_ASKED} questions were asked")

    @property
    def questions_path(self) -> str:
        """Where the questions file is in the repository."""
        return questions_path(self.questions)

    @property
    def asked(self) -> int:
        return self.right + len(self.wrong) + len(self.no_answer)


@dataclass(frozen=True)
class ShownResult:
    """A result that belongs to its catalog entry."""

    result: RightAnswers
    # False when the catalog does not say which version it means. The page then says so.
    version_in_catalog: bool


def parse_right_answers(loaded: Any) -> dict[str, RightAnswers]:
    """Read the published list. Anything malformed is an error, never an empty column."""
    if not isinstance(loaded, list) or not all(isinstance(entry, dict) for entry in loaded):
        raise RightAnswersError("right answers must be a JSON list of objects")
    names = {field.name for field in fields(RightAnswers)}
    if any(set(entry) != names for entry in loaded):
        raise RightAnswersError("a right answers entry has missing or unknown fields")
    entries = [RightAnswers(**entry) for entry in loaded]
    result = {entry.slug: entry for entry in entries}
    if len(result) != len(entries):
        raise RightAnswersError("right answers list a server twice")
    return result


def _same_name(registry: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if registry == "pypi" else name


def match_catalog(result: RightAnswers, server: Server) -> ShownResult:
    """Refuse a result that is not about this very catalog entry."""
    registry = str(server.source.kind)
    separator = "==" if registry == "pypi" else "@"
    # The first character is skipped, because an npm scope begins with @.
    name, _, pinned = server.source.reference[1:].partition(separator)
    name = server.source.reference[:1] + name
    if (registry, _same_name(registry, name)) != (
        result.registry,
        _same_name(result.registry, result.package),
    ):
        raise RightAnswersError(
            f"{server.slug}: the catalog entry is {registry}:{name}, "
            f"the result is about {result.registry}:{result.package}"
        )
    in_slug = _SLUG_VERSION.search(server.slug)
    other = in_slug and in_slug[1] != re.sub(r"[^0-9a-z]+", "-", result.version.lower())
    if (pinned and pinned != result.version) or other:
        raise OtherVersionError(
            f"{server.slug}: the catalog entry is about another version than {result.version}"
        )
    return ShownResult(result, version_in_catalog=bool(pinned or in_slug))


def shown_results(
    results: Mapping[str, RightAnswers] | None,
    servers: Iterable[Server],
    withheld: Collection[str],
    *,
    today: date,
) -> dict[str, ShownResult]:
    """The results to show, each checked against the server that it is shown for.

    A result for another version than the catalog has now is left out with a warning, so
    updating an entry does not stop the site. An unknown slug does stop it. ``today`` is the
    UTC date of the build.
    """
    catalog = {server.slug: server for server in servers}
    shown = {}
    for slug, result in (results or {}).items():
        if date.fromisoformat(result.date) > today:
            raise RightAnswersError(f"{slug}: the date {result.date} is in the future")
        if slug not in catalog:
            raise RightAnswersError(
                f"right answers name a server outside the catalog: {slug}; when a new version "
                "changed its slug, correct the results file by hand"
            )
        try:
            shown[slug] = match_catalog(result, catalog[slug])
        except OtherVersionError as error:
            _log.warning("a right answers result is left out: %s", error)
    return {slug: result for slug, result in shown.items() if slug not in withheld}


def _number(text: str) -> float:
    return float(text) + 0.0  # The addition turns -0.0 into 0.0. The runner writes both as 0.


def _text(value: Any) -> str:
    """JSON text to compare by, so that false is not 0.

    The runner reads every number as a 64-bit float and writes it in its own way, 14.0 as 14
    for example. So numbers are compared as such floats.
    """
    plain = json.loads(json.dumps(value), parse_int=_number, parse_float=_number)
    return json.dumps(plain, sort_keys=True)


def _check_run(run: Any, asked: dict[str, Any]) -> tuple[dict[str, str], datetime]:
    """One run's verdicts and its end, after comparing it with the questions file."""
    if not isinstance(run, dict) or run.get("schema") != RESULTS_SCHEMA:
        raise RightAnswersError("not a correctness result file")
    for key in ("server", "registry", "package", "version"):
        if _text(run[key]) != _text(asked[key]):
            raise RightAnswersError(f"the run and the questions file differ in {key}")
    if run["run"]["network"] != "none" or not run["run"]["image"]:
        raise RightAnswersError("the server did not run in a container without a network")
    ids = [[item["id"] for item in items] for items in (run["results"], asked["questions"])]
    if _text(ids[0]) != _text(ids[1]):
        raise RightAnswersError("the run did not put exactly the questions of the file")
    verdicts = {}
    for result, question in zip(run["results"], asked["questions"], strict=True):
        thrown_out = "thrown_out" in question
        empty = {"sources": []}
        if any(_text(result[key]) != _text(question.get(key, empty.get(key))) for key in _COPIED):
            raise RightAnswersError(f"{question['id']}: the run asked something else than the file")
        if result["verdict"] not in ("right", "wrong", "no answer", "thrown out"):
            raise RightAnswersError(f"{question['id']}: was not asked")
        if (result["verdict"] == "thrown out") != thrown_out:
            raise RightAnswersError(f"{question['id']}: thrown out in only one of run and file")
        verdicts[question["id"]] = result["verdict"]
    counts = {name: list(verdicts.values()).count(name) for name in _VERDICTS}
    counts["asked"] = sum(verdict != "thrown out" for verdict in verdicts.values())
    if _text(run["totals"]) != _text(counts):
        raise RightAnswersError("the totals of the run do not match its results")
    return verdicts, datetime.fromisoformat(run["run"]["finished_at"]).astimezone(UTC)


def summarize_runs(
    slug: str,
    questions: tuple[str, str, dict[str, Any]],
    runs: tuple[Any, Any],
    *,
    rechecked: Collection[str],
    now: datetime,
) -> RightAnswers:
    """Turn two full runs of one questions file into one publishable entry, or refuse.

    ``questions`` is the name of the file, the commit that holds it, and its content.
    ``rechecked`` names the wrong answers that a person has confirmed by hand.
    """
    name, commit, asked = questions
    (first, began), (second, ended) = (_check_run(run, asked) for run in runs)
    if not began < ended <= now:
        raise RightAnswersError(
            "the second run must be later than the first, and not in the future"
        )
    if _text(runs[0]["run"]["image"]) != _text(runs[1]["run"]["image"]):
        raise RightAnswersError("the two runs used different images")
    if first != second:
        raise RightAnswersError("the two runs do not agree")
    ids = {v: [i for i, found in first.items() if found == v] for v in {*first.values(), "wrong"}}
    if set(ids["wrong"]) != set(rechecked):
        raise RightAnswersError(f"check by hand and name exactly these wrong: {ids['wrong']}")
    return RightAnswers(
        slug=slug,
        registry=asked["registry"],
        package=asked["package"],
        version=asked["version"],
        date=ended.date().isoformat(),
        questions=name,
        questions_commit=commit,
        right=len(ids.get("right", [])),
        wrong=ids["wrong"],
        no_answer=ids.get("no answer", []),
        thrown_out=len(ids.get("thrown out", [])),
    )


def replace_entry(old: Mapping[str, RightAnswers], new: RightAnswers) -> dict[str, RightAnswers]:
    """Add or update one entry. An older version or date never replaces a newer one."""
    before = old.get(new.slug)
    if before is not None:
        if (before.registry, before.package) != (new.registry, new.package):
            raise RightAnswersError(f"{new.slug}: the published result is about another package")
        if before.version != new.version:
            both = [before.version, new.version]
            if not all(re.fullmatch(r"\d+(\.\d+)*", version) for version in both):
                raise RightAnswersError(f"cannot tell which is newer: {' or '.join(both)}")
            published, tested = ([int(part) for part in version.split(".")] for version in both)
            if tested < published:
                raise RightAnswersError(f"a result for the newer {before.version} is published")
        elif new.date < before.date:
            raise RightAnswersError(f"a newer result from {before.date} is published")
    return {**old, new.slug: new}
