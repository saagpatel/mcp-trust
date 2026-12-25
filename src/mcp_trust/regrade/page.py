"""Build the "How firm are these grades?" page and its data from the July snapshot.

The page is static HTML plus two same-origin scripts. Bars are rendered here, so
they show without JavaScript. Only the 23 published entries go in. A withheld
entry never reaches this module's output, and the build refuses a snapshot
entry that is withheld, has no tools, or does not grade to its published letter.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from html import escape
from pathlib import Path
from typing import Any

from mcp_trust.api.web import _GRADE_CSS, _page
from mcp_trust.core.governance import FreshnessState, assess_scan_freshness
from mcp_trust.regrade import baseline as bl
from mcp_trust.regrade import firmness as fm

ROUTE = "how-firm-are-these-grades"
_ASSETS = Path(__file__).parent / "assets"
_DIM_LABELS = {
    "file_access": "File access",
    "network_access": "Network access",
    "shell_execution": "Shell execution",
    "destructive": "Destructive",
    "exfiltration": "Exfiltration",
}


class PageDataError(ValueError):
    pass


def withheld_slugs() -> set[str]:
    masked = set(bl._load_json(bl.MASKED_PATH))
    disposition = {e["slug"] for e in bl._load_json(bl.DISPOSITION_POLICY_PATH)["entries"]}
    return masked | disposition


def build_data(
    snapshot: dict[str, Any] | None = None, *, now: datetime | None = None
) -> dict[str, Any]:
    snapshot = snapshot or bl.load_snapshot()
    now = now or datetime.now(tz=UTC)
    withheld = withheld_slugs()
    servers = []
    for s in snapshot["servers"]:
        if s["slug"] in withheld:
            raise PageDataError("a withheld entry is in the snapshot")
        tools = s["evidence"]["tool_count"]
        if isinstance(tools, bool) or not isinstance(tools, int) or tools < 1:
            raise PageDataError(f"{s['slug']} has no tools, so it was never tested")
        published = fm._number(s["danger_score"], "published danger score", low=0.0, high=10.0)
        risk = bl.risk_from_server(s)
        freshness = assess_scan_freshness(s.get("scanned_at"), now)
        entry = {
            "freshness": freshness.state.value,
            "valid_through": (
                freshness.stale_after.date().isoformat() if freshness.stale_after else None
            ),
            "slug": s["slug"],
            "name": s["name"],
            "dimensions": {d: s["dimensions"][d] for d in fm.DIMENSIONS},
            "critical": risk.count(bl.Severity.CRITICAL) > 0,
            "tools": s["evidence"]["tool_count"],
            "published_grade": s["grade"],
            "published_danger": published,
        }
        if fm.letter(entry["dimensions"], entry["critical"], fm.default_weights()) != s["grade"]:
            raise PageDataError(f"{s['slug']} does not grade to its published letter")
        servers.append(entry)
    counts = fm.letter_counts(servers, fm.nudged_weight_sets())
    for entry in servers:
        c = counts[entry["slug"]]
        entry["counts"] = c
        entry["steady"] = c[entry["published_grade"]] / fm.NUDGE_DRAWS
    servers.sort(key=lambda e: (-e["steady"], e["slug"]))
    return {
        "scan_date": snapshot["generated_from_scan_at"][:10],
        "scanner": sorted({s["engine_version"] for s in snapshot["servers"]}),
        "built_on": now.astimezone(UTC).date().isoformat(),
        "spread_check": {
            str(round(sp * 100)): fm.never_moving(servers, sp) for sp in (0.1, 0.2, 0.3)
        },
        "draws": fm.NUDGE_DRAWS,
        "seed": fm.NUDGE_SEED,
        "spread": fm.NUDGE_SPREAD,
        "weights": fm.default_weights(),
        "servers": servers,
    }


def _pill(entry: dict[str, Any], extra: str = "") -> str:
    """Published letter, in the catalog's way: a grade past its horizon is grey and labelled."""
    g = entry["published_grade"]
    state = entry["freshness"]
    if state == FreshnessState.FRESH.value:
        return f'<span class="pill {extra}g-{g}">{g}</span>'
    label = "stale" if state == FreshnessState.STALE.value else "freshness unknown"
    return f'<span class="pill {extra}stale">{g} ({label})</span>'


def _valid_text(entry: dict[str, Any]) -> str:
    if entry["valid_through"] is None:
        return "valid-through date unknown"
    word = "was valid through" if entry["freshness"] != "FRESH" else "valid through"
    return f"{word} {entry['valid_through']}"


def _bar(entry: dict[str, Any], draws: int) -> str:
    parts = []
    for letter_ in fm.LETTERS:
        n = entry["counts"][letter_]
        if n:
            pct = 100 * n / draws
            parts.append(
                f'<span class="seg g-{letter_}" style="width:{pct:.3f}%">'
                f"{letter_ if pct >= 6 else ''}</span>"
            )
    text = ", ".join(
        f"{letter_} {100 * entry['counts'][letter_] / draws:.1f}%"
        for letter_ in fm.LETTERS
        if entry["counts"][letter_]
    )
    return (
        f'<li><span class="bname">{escape(entry["name"])} '
        f"{_pill(entry)}</span>"
        f'<span class="bar" role="img" aria-label="{escape(text)}">{"".join(parts)}</span>'
        f'<span class="btext">{escape(text)}</span></li>'
    )


def _row(entry: dict[str, Any]) -> str:
    g = entry["published_grade"]
    now_class = "stale" if entry["freshness"] != FreshnessState.FRESH.value else f"g-{g}"
    return (
        f'<li class="srv" data-slug="{escape(entry["slug"])}">'
        f'<span class="sname">{escape(entry["name"])}</span>'
        f'<span class="cell"><span class="cap">Published</span>{_pill(entry)}'
        f'<span class="cap vt">{escape(_valid_text(entry))}</span></span>'
        '<span class="cell"><span class="cap">With these weights</span>'
        f'<span class="pill now {now_class}">{g}</span> <span class="moved"></span></span>'
        '<span class="cell"><span class="cap">Danger score</span>'
        f'<span class="score num">{entry["published_danger"]:.2f}</span></span></li>'
    )


def _sliders(weights: dict[str, float]) -> str:
    out = []
    for d in fm.DIMENSIONS:
        out.append(
            f'<div class="slider"><label for="w-{d}">{_DIM_LABELS[d]}</label>'
            f'<input id="w-{d}" type="range" min="0" max="5" step="0.05" '
            f'value="{weights[d]}" disabled>'
            f'<output id="o-{d}" for="w-{d}" aria-live="off">{weights[d]:.2f}</output></div>'
        )
    return "".join(out)


_STYLE = """
.pill.g-A,.seg.g-A{background:%(A)s}.pill.g-B,.seg.g-B{background:%(B)s}
.pill.g-C,.seg.g-C{background:%(C)s}.pill.g-D,.seg.g-D{background:%(D)s}
.pill.g-F,.seg.g-F{background:%(F)s}
.pill.stale{background:%(unscanned)s}
.stale-note{border-left:3px solid #bf8700;padding-left:.75rem;margin:1rem 0}
.note{color:#57606a}.vt{display:block;margin:0}
.card h2{margin-bottom:.75rem}.card p{margin:.9rem 0}
.sliders{display:grid;grid-template-columns:repeat(auto-fit,minmax(24rem,1fr));
gap:1.1rem 3rem;margin:1.5rem 0}
.slider{display:grid;grid-template-columns:9rem 1fr 3.2rem;gap:.75rem;align-items:center}
.slider input{width:100%%;min-height:2rem}
.slider output{font-variant-numeric:tabular-nums;text-align:right}
.num{font-variant-numeric:tabular-nums}.moved{font-weight:600;white-space:nowrap}
button{font:inherit;padding:.5rem 1rem;border:1px solid #d0d7de;margin:.5rem 0 1.25rem;
border-radius:6px;background:#fff;color:inherit;cursor:pointer}
button:focus-visible,input:focus-visible{outline:3px solid #0969da;outline-offset:2px}
#live-status{margin:0 0 1.25rem;font-weight:600}
ul.srvlist{list-style:none;margin:0;padding:0}
li.srv{display:grid;grid-template-columns:minmax(12rem,2fr) 1fr 2.6fr 1.3fr;
gap:.4rem 1rem;align-items:center;padding:.7rem .5rem;border-top:1px solid #eaeef2}
.sname{font-weight:600}.cap{color:#57606a;font-size:.8rem;margin-right:.4rem}
li.is-moved{background:#fff8c5}
ul.bars{list-style:none;display:grid;gap:.75rem;margin:0;padding:0}
ul.bars li{display:grid;
grid-template-columns:minmax(9rem,14rem) 1fr;gap:.25rem .75rem;align-items:center}
.bar{display:flex;height:1.4rem;border-radius:4px;overflow:hidden;background:#d0d7de}
.seg{color:#fff;font-size:.75rem;font-weight:700;text-align:center;line-height:1.4rem;overflow:hidden}
.btext{grid-column:2;font-size:.75rem;color:#57606a}
.claim{border-left:3px solid #d0d7de;padding-left:.75rem}
@media (max-width:40rem){ul.bars li{grid-template-columns:1fr}
.btext{grid-column:1}
.slider{grid-template-columns:6.5rem 1fr 2.8rem;gap:.5rem}
.sliders{grid-template-columns:1fr}
li.srv{display:flex;flex-wrap:wrap;gap:.35rem 1.1rem}
.sname{flex:0 0 100%%}
.site-header{flex-wrap:wrap;padding:.6rem 1rem}
.site-header .tagline{display:none}
.card{padding:1rem}
}
@media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}a{color:#58a6ff}
.site-header,.card,button{background:#161b22;color:#e6edf3;border-color:#30363d}
.site-header .logo{color:#e6edf3}
li.srv{border-color:#30363d}
.page-subtitle,.btext,.cap,.site-header .tagline{color:#9da7b3}
li.is-moved{background:#3d2e00}
.bar{background:#30363d}
.claim{border-color:#30363d}
.note{color:#9da7b3}
}
"""


def _stale_note(data: dict[str, Any]) -> str:
    rows = data["servers"]
    stale = [e for e in rows if e["freshness"] == FreshnessState.STALE.value]
    unknown = [e for e in rows if e["freshness"] == FreshnessState.UNKNOWN.value]
    if not stale and not unknown:
        return ""
    dates = sorted(e["valid_through"] for e in rows if e["valid_through"])
    parts = []
    if stale:
        parts.append(
            f"{len(stale)} of {len(rows)} grades are stale: they are past their valid-through "
            f"date (the earliest was {dates[0]}; this page was built on {data['built_on']})"
        )
    if unknown:
        parts.append(f"{len(unknown)} have no usable scan date, so their freshness is unknown")
    return (
        '<p class="stale-note" role="note"><strong>Not current.</strong> '
        + "; ".join(parts)
        + ". They have not been re-scanned since and are shown here only to explain the "
        "method.</p>"
    )


def render(data: dict[str, Any]) -> str:
    draws = data["draws"]
    scanner = ", ".join(f"MCPAudit {v}" for v in data["scanner"])
    style = _STYLE % {
        k: v for k, v in _GRADE_CSS.items() if k in {"A", "B", "C", "D", "F", "unscanned"}
    }
    never = [e for e in data["servers"] if e["steady"] == 1.0]
    payload = (
        json.dumps(data, sort_keys=True)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    body = (
        f"<style>{style}</style><main>"
        '<h1 class="page-title">How firm are these grades?</h1>'
        f'<p class="page-subtitle">These are the published grades from the scan of '
        f"{escape(data['scan_date'])}, made with {escape(scanner)}. A later rescan may replace "
        "them. Nothing on this page changes a published grade.</p>"
        + _stale_note(data)
        + '<div class="card"><h2>Move the weights</h2>'
        "<p>Each slider is the weight of one danger dimension. At rest they are the published "
        "weights and every letter equals the published one. Bands and the critical-finding "
        "cap stay as published.</p>"
        f'<div class="sliders">{_sliders(data["weights"])}</div>'
        '<p><button id="reset" type="button" disabled>Reset to published weights</button></p>'
        '<p id="zero-note" hidden>All weights are 0, so every score is 0 and every letter is A '
        "by arithmetic, except entries with a critical finding, which stay capped at D. "
        "That says nothing about the servers.</p>"
        '<p id="live-status" role="status" aria-live="polite"></p>'
        '<p id="needs-js" class="note">The sliders need JavaScript from this site. Until it '
        "runs, or if it is blocked, they stay switched off. The published letters and the "
        "bars below still show.</p>"
        '<ul class="srvlist">' + "".join(_row(e) for e in data["servers"]) + "</ul></div>"
        '<div class="card"><h2>Which letters survive a nudge?</h2>'
        f"<p>Each weight was multiplied by its own random factor between 0.8 and 1.2, "
        f"{draws:,} times, with a fixed seed ({data['seed']}). Each bar shows the share of "
        "those draws that gave each letter. Grades that moved least come first.</p>"
        f'<p class="claim"><strong>A steady grade is not proof of a true one.</strong> It only '
        "means the letter survives small changes to the weights, not that the weights, the "
        "scanner or the rules are right.</p>"
        f"<p>{len(never)} of {len(data['servers'])} grades did not move in any draw. "
        "A steady A does not mean safe, and a steady F is not a stronger accusation. "
        "That is about small changes around the published weights. The sliders above can "
        "go much further, so a grade that is steady here can still change when you drag "
        "one far: for example, lowering file access makes some B grades into A.</p>"
        "<p>The 20 percent range is our choice; a wider range moves more letters. "
        f"With 10 percent, {data['spread_check']['10']} of {len(data['servers'])} grades did not "
        f"move in any of the {draws:,} draws; with 20, {data['spread_check']['20']}; "
        f"with 30, {data['spread_check']['30']}.</p>"
        '<ul class="bars">'
        + "".join(_bar(e, draws) for e in data["servers"])
        + "</ul></div></main>"
        '<script type="application/json" id="firmness-data">' + payload + "</script>"
        f'<script src="/{ROUTE}/firmness.js"></script>'
        f'<script src="/{ROUTE}/firmness-page.js"></script>'
    )
    return _page("How firm are these grades? - MCP Trust", body)


def write_page(out_dir: Path, data: dict[str, Any] | None = None) -> Path:
    target = Path(out_dir) / ROUTE
    target.mkdir(parents=True, exist_ok=True)
    data = data or build_data()
    (target / "index.html").write_text(render(data), encoding="utf-8")
    for name in ("firmness.js", "firmness-page.js"):
        shutil.copyfile(_ASSETS / name, target / name)
    return target


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Write the firmness page into a site folder.")
    parser.add_argument("--out", default="site", help="site output folder (default: ./site)")
    args = parser.parse_args(argv)
    print(write_page(Path(args.out)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
