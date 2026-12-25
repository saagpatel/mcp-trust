"""Results of the correctness exam: how many answers of a server were right.

This is separate from grading on purpose. Nothing here is an input to a danger grade,
a transparency level, a badge or the JSON API.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection
from dataclasses import asdict, dataclass
from datetime import date, datetime
from typing import Any

RESULTS_SCHEMA = "correctness-results/1"
MIN_ASKED = 10
_COUNTED = {"right": "right", "wrong": "wrong", "no answer": "no_answer"}


@dataclass(frozen=True)
class RightAnswers:
    """One server version's published exam result."""

    slug: str
    package: str
    version: str
    date: str
    right: int
    wrong: int
    no_answer: int
    thrown_out: int

    def __post_init__(self) -> None:
        for name in ("slug", "package", "version"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} is missing")
        if not isinstance(self.date, str) or date.fromisoformat(self.date).isoformat() != self.date:
            raise ValueError(f"{self.slug}: date must be YYYY-MM-DD")
        for name in ("right", "wrong", "no_answer", "thrown_out"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"{self.slug}: {name} must be a count")
        if self.asked < MIN_ASKED:
            raise ValueError(f"{self.slug}: fewer than {MIN_ASKED} questions were asked")

    @property
    def asked(self) -> int:
        return self.right + self.wrong + self.no_answer


def parse_right_answers(loaded: Any) -> dict[str, RightAnswers]:
    """Read the published list. Anything malformed is an error, never an empty column."""
    if not isinstance(loaded, list) or not all(isinstance(entry, dict) for entry in loaded):
        raise ValueError("right answers must be a JSON list of objects")
    try:
        entries = [RightAnswers(**entry) for entry in loaded]
    except TypeError as exc:
        raise ValueError(f"right answers entry has missing or unknown fields: {exc}") from exc
    result = {entry.slug: entry for entry in entries}
    if len(result) != len(entries):
        raise ValueError("right answers list a server twice")
    return result


def summarize_runs(
    slug: str, first: dict[str, Any], second: dict[str, Any], *, rechecked: Collection[str]
) -> dict[str, Any]:
    """Turn two full runs of the exam into one publishable entry, or refuse.

    ``rechecked`` names the wrong answers that a person has confirmed by hand.
    """
    verdicts: list[dict[str, str]] = []
    for run in (first, second):
        if run.get("schema") != RESULTS_SCHEMA:
            raise ValueError("not a correctness result file")
        about = run.get("run") or {}
        if about.get("network") != "none" or not about.get("image"):
            raise ValueError("the server did not run in a container without a network")
        results = run.get("results") or []
        by_id = {str(result["id"]): str(result["verdict"]) for result in results}
        if len(by_id) != len(results):
            raise ValueError("a question appears twice")
        unknown = set(by_id.values()) - {*_COUNTED, "thrown out"}
        if unknown:
            raise ValueError(f"not every question was asked: {sorted(unknown)}")
        verdicts.append(by_id)
    same = ("server", "registry", "package", "version")
    if any(first.get(key) != second.get(key) for key in same):
        raise ValueError("the two runs are of different servers")
    if first["run"]["image"] != second["run"]["image"]:
        raise ValueError("the two runs used different images")
    if first["run"].get("finished_at") == second["run"].get("finished_at"):
        raise ValueError("the same run was given twice")
    if verdicts[0] != verdicts[1]:
        raise ValueError("the two runs do not agree")
    wrong = {name for name, verdict in verdicts[0].items() if verdict == "wrong"}
    if wrong != set(rechecked):
        raise ValueError(f"check by hand and name exactly these wrong answers: {sorted(wrong)}")
    counts = Counter(verdicts[0].values())
    return asdict(
        RightAnswers(
            slug=slug,
            package=first["package"],
            version=first["version"],
            date=datetime.fromisoformat(second["run"]["finished_at"]).date().isoformat(),
            thrown_out=counts["thrown out"],
            **{field: counts[verdict] for verdict, field in _COUNTED.items()},
        )
    )
