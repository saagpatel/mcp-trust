# ruff: noqa: E501
"""The replay page: static HTML, one script and one stylesheet, data files beside them.

No outside scripts, fonts or requests: the page only reads files from its own folder.
Every figure that reaches the HTML is escaped here; names from the registry reach the
page only through the script's textContent calls.
"""

from __future__ import annotations

import json
import shutil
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
        f"<li>{escape(str(n))} {escape(NOTE_LABELS.get(k, k))}.</li>"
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
Each bubble is a publisher. Its area is the number of servers it lists that week.
<span id="span"></span></p>
<noscript><p class="panel">This page needs JavaScript to draw the replay. Nothing is loaded from other sites.</p></noscript>
<p id="error" class="panel" hidden>The history file could not be loaded.</p>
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
<p class="small">Click any number to see the names behind it. Click a bubble to see that publisher.</p>
</section>
<canvas id="bubbles" role="img" aria-label="Publisher bubbles"></canvas>
<h2>Largest publishers that week</h2>
<table id="top" tabindex="-1"><thead><tr><th>Publisher</th><th>Listed</th><th>Arrived</th><th>Left</th></tr></thead><tbody></tbody></table>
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
<li>Weeks end on Sunday at 00:00 UTC. The last step is the moment of the read.</li>
<li>For any two steps, the later count equals the earlier count, plus arrivals, minus departures, exactly. We check this for the total, for each of the top 200 publishers, and for everyone else as one group.</li>
<li>No listed server was contacted. Only the registry's public list was read.</li>
</ul>
{_comparison(comparison)}
<h2>Data</h2>
<p>This data comes from the Official MCP Registry, read on {when} UTC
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


def write_page(data_dir: Path, out_dir: Path) -> dict[str, int]:
    """Write ``boom/`` into ``out_dir`` from a history folder; returns byte sizes."""
    history = json.loads((data_dir / "history.json").read_text(encoding="utf-8"))
    comp_path = data_dir / "comparison.json"
    comparison = json.loads(comp_path.read_text(encoding="utf-8")) if comp_path.exists() else []
    target = out_dir / "boom"
    if target.exists():
        raise FileExistsError(f"{target} already exists; move it away first")
    target.mkdir(parents=True)
    (target / "index.html").write_text(render_index(history, comparison), encoding="utf-8")
    static = resources.files("mcp_trust.replay") / "static"
    for name in ("replay.js", "replay.css"):
        (target / name).write_text((static / name).read_text(encoding="utf-8"), encoding="utf-8")
    shutil.copy2(data_dir / "history.json", target / "history.json")
    if (data_dir / "rows").is_dir():
        shutil.copytree(data_dir / "rows", target / "rows")
    sizes = {p.name: p.stat().st_size for p in target.glob("*") if p.is_file()}
    sizes["rows_total"] = sum(p.stat().st_size for p in target.glob("rows/*"))
    return sizes
