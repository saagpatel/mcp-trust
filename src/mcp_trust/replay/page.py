# ruff: noqa: E501
"""The replay page: static HTML, one script and one stylesheet, data files beside them.

No outside scripts, fonts or requests: the page only reads files from its own folder.
Every figure that reaches the HTML is escaped here; names from the registry reach the
page only through the script's textContent calls.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

from mcp_trust.api.web import _PAGE_STYLE, _header

TITLE = "The MCP boom, week by week"
NOTE_LABELS = {
    "duplicate_versions": "repeated version rows",
    "rows_without_name_or_version": "rows without a name or version",
    "servers_without_usable_publish_time": "servers with no usable publish time",
    "version_dates_ignored": "version dates that were missing, in the future or before 2025",
    "deleted_servers_without_usable_time": "deleted servers with no usable time",
    "departure_before_birth_set_to_birth": "departures dated before the arrival, set to the arrival",
    "departures_dated_by_update_time": "departures dated by the update time",
    "versions_without_status_counted_as_listed": "versions with no status, counted as listed",
    "servers_published_during_the_read": "servers first published while the read was running, left out",
    "version_dates_during_the_read_ignored": "version dates from while the read was running, left out",
    "servers_listed_through_a_gap_with_every_version_deleted": "servers that came back after every version was deleted, counted as listed through the gap",
    "deletions_after_read_start_kept_listed": "servers with a deletion time after the read began, kept as listed",
    "registry_entries_skipped_by_the_reader": "registry entries the reader could not use",
}


def _notes(history: dict[str, Any]) -> str:
    items = [
        f"<li>{escape(str(n))} {escape(NOTE_LABELS.get(str(k), str(k)))}.</li>"
        for k, n in history.get("notes", {}).items()
    ]
    return (
        "<ul class=notes>" + "".join(items) + "</ul>" if items else "<p>Nothing was set aside.</p>"
    )


def _comparison(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    lines = "".join(
        f"<li>{escape(str(r['label']))}: we count {int(r['ours']):,} "
        f"({escape(str(r.get('our_unit', 'distinct server names still listed')))}). "
        f"The other tracker states {int(r['expected']):,} "
        f"({escape(str(r.get('their_wording', 'its stated figure')))}; "
        f"{escape(str(r.get('their_unit', 'unit not confirmed')))}). "
        f"The difference is {float(r['difference']):+.1%}.</li>"
        for r in rows
    )
    return (
        "<h2>Checked against another tracker</h2><p>We compared two dates with numbers that "
        'another tracker states on <a href="https://apitracker.io/mcp-growth" rel="noopener">'
        f"apitracker.io/mcp-growth</a>. We copied no series. We cannot confirm what the other "
        "tracker counts, so a small difference does not show that the two count the same "
        f"thing.</p><ul class=notes>{lines}</ul>"
    )


def render_index(history: dict[str, Any], comparison: list[dict[str, Any]]) -> str:
    read = history.get("read", {})
    when = escape(str(read.get("started_at", "unknown")))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(TITLE)}</title>
<style>{_PAGE_STYLE}</style><link rel="stylesheet" href="/boom/replay.css"></head>
<body>{_header()}
<main class="boom">
<h1>{escape(TITLE)}</h1>
<p class="lede">The public list of MCP servers grew very fast. Drag the slider to replay it.
Each coloured bubble is one publisher. The grey bubble is all other publishers together.
Area is the number of servers listed that week. All times on this page are UTC.
<span id="span"></span></p>
<noscript><p class="panel">This page needs JavaScript to draw the replay. Nothing is loaded from other sites.</p></noscript>
<p id="loading" class="panel">Loading. If this stays here, the browser is blocking the page's own script.</p>
<p id="error" class="panel" role="alert" hidden>The history file could not be loaded.</p>
<div id="ready" hidden>
<section class="panel" aria-label="Replay controls">
<div class="controls">
<button id="prev" type="button" aria-label="Previous week">&larr;</button>
<input id="week" type="range" min="0" max="0" step="1" value="0" disabled aria-label="Week">
<button id="next" type="button" aria-label="Next week">&rarr;</button>
<button id="play" type="button" aria-pressed="false">Play</button>
</div>
<p id="when" aria-live="polite"></p>
<div class="stats">
<div><div class="big" id="total"></div><div class="label">servers listed</div></div>
<div><div class="big" id="arrived"></div><div class="label">arrived that week</div></div>
<div><div class="big" id="left"></div><div class="label">left that week</div></div>
</div>
<p class="small">The listed number takes you to the table. The arrived and left numbers, and the numbers in
the table, open the names behind them. Click a coloured bubble to see its publisher; the bubbles cannot be reached by keyboard, so use the table.</p>
</section>
<canvas id="bubbles" role="img" aria-label="Publisher bubbles"></canvas>
<h2>Publishers that week, largest first</h2>
<p class="small" id="top-note">Every named publisher that week is here; all others are together in one row.
The table has the same numbers as the bubbles and can be used without them.</p>
<a class="skip" href="#after-table">Skip the table</a>
<div class="tablewrap" role="region" aria-labelledby="top-note" tabindex="0">
<table id="top" tabindex="-1"><thead><tr><th>Publisher</th><th>Listed</th><th>Arrived</th><th>Left</th></tr></thead><tbody></tbody></table>
</div>
<div id="after-table" tabindex="-1"></div>
<section id="rows" class="panel" hidden aria-label="Rows">
<h3 id="rows-title" tabindex="-1" aria-live="polite"></h3><p id="rows-note" class="small"></p>
<ol id="rows-list"></ol><button id="rows-more" type="button" hidden></button>
<button id="rows-close" type="button">Close</button>
</section>
</div>
<h2>What this does and does not show</h2>
<ul class="notes">
<li>We count server names. A name arrives when any of its versions was first published. It leaves when every version has a deleted status. We say nothing about why.</li>
<li>Edits to an entry can be lost. The registry keeps the latest state of each entry, so an earlier edit leaves no trace here.</li>
<li>A rename looks like one server leaving and another arriving.</li>
<li>This is how the registry looks today when read back in time. It is not what people saw then.</li>
<li>Weeks end on Sunday at 00:00. <span id="last-step"></span></li>
<li>For any two steps, the later count equals the earlier count, plus arrivals, minus departures, exactly. We check this for the total, for each named publisher and for everyone else as one group. Named publishers are the 200 with the most names ever, plus every publisher that was among the 20 largest in any week.</li>
<li>No listed server was contacted. Only the registry's public list was read.</li>
</ul>
{_comparison(comparison)}
<h2>Data</h2>
<p>This data comes from the Official MCP Registry, read on {when}
({escape(str(read.get("pages", "?")))} pages, {escape(str(read.get("rows", "?")))} version rows).
Its terms dedicate registry data to the public domain (CC0 1.0). Names are shown as plain text.
This page is not affiliated with the registry.
See the <a href="https://registry.modelcontextprotocol.io/" rel="noopener">registry</a> for the source.</p>
<p>Set aside while rebuilding:</p>
{_notes(history)}
</main>
<script src="/boom/replay.js" defer></script>
</body></html>
"""


def check_history(history: Any) -> None:
    """Refuse a history file whose shape the page cannot draw (the page checks it again)."""
    bad = ValueError("the history file is not in the expected shape")
    if not isinstance(history, dict) or history.get("schema") != 2:
        raise bad
    frames = history.get("frames")
    if not isinstance(frames, list) or not frames:
        raise bad
    for frame in frames:
        if not isinstance(frame, dict) or not isinstance(frame.get("partial"), bool):
            raise bad
        try:
            moment = datetime.fromisoformat(str(frame.get("t")))
        except ValueError:
            raise bad from None
        if moment.tzinfo is None:
            raise bad
    n = len(frames)

    def ints(values: Any) -> bool:
        return (
            isinstance(values, list)
            and len(values) == n
            and all(isinstance(v, int) and not isinstance(v, bool) for v in values)
        )

    total = history.get("total")
    groups = history.get("groups")
    if not isinstance(total, dict) or not all(ints(total.get(k)) for k in ("c", "a", "d")):
        raise bad
    if not ints(history.get("publishers")) or not ints(history.get("other_publishers")):
        raise bad
    if not isinstance(groups, list) or not groups:
        raise bad
    for g in groups:
        if not isinstance(g, dict) or not isinstance(g.get("id"), str):
            raise bad
        if not ints(g.get("a")) or not ints(g.get("d")):
            raise bad


def _new_sibling(out_dir: Path) -> Path:
    for counter in range(1, 1000):
        sibling = out_dir.with_name(f"{out_dir.name}.building-{os.getpid()}-{counter}")
        try:
            sibling.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            continue
        return sibling
    raise FileExistsError("could not allocate a working folder")


def write_page(
    data_dir: Path, out_dir: Path, comparison: list[dict[str, Any]] | None = None
) -> dict[str, int]:
    """Write ``boom/`` into ``out_dir`` from a history folder; returns byte sizes.

    The page is built in a working folder next to ``boom/`` and renamed into place, so a failure
    leaves no half-built ``boom/``. An existing ``boom/`` is refused. ``comparison`` is shown when
    given; otherwise a ``comparison.json`` in the history folder is used if there is one.
    """
    out_dir = Path(os.path.abspath(out_dir))
    if out_dir.exists() and os.path.samefile(out_dir, os.getcwd()):
        raise ValueError("the output folder is the current folder; give a new folder name")
    history = json.loads((data_dir / "history.json").read_text(encoding="utf-8"))
    check_history(history)
    comp_path = data_dir / "comparison.json"
    shown: list[dict[str, Any]] = (
        comparison
        if comparison is not None
        else (json.loads(comp_path.read_text(encoding="utf-8")) if comp_path.exists() else [])
    )
    target = out_dir / "boom"
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"{target} already exists; move it away first")
    work = _new_sibling(out_dir)  # beside the site folder, never inside it: it could be deployed
    try:
        (work / "index.html").write_text(render_index(history, shown), encoding="utf-8")
        static = resources.files("mcp_trust.replay") / "static"
        for name in ("replay.js", "replay.css"):
            (work / name).write_text((static / name).read_text(encoding="utf-8"), encoding="utf-8")
        shutil.copy2(data_dir / "history.json", work / "history.json")
        if (data_dir / "rows").is_dir():
            shutil.copytree(data_dir / "rows", work / "rows")
        out_dir.mkdir(parents=True, exist_ok=True)
        os.rename(work, target)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    sizes = {p.name: p.stat().st_size for p in target.glob("*") if p.is_file()}
    sizes["rows_total"] = sum(p.stat().st_size for p in target.glob("rows/*"))
    return sizes
