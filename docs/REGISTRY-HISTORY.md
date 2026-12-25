# Registry history: the weekly copy

This saves one dated, compressed read of the whole MCP registry each week, rebuilds the
weekly history from it, and writes a short note on what changed most. Raw copies stay on
the machine and out of git.

## What a run does

1. Reads `/v0.1/servers` with deleted entries included: 100 per page, one request at a
   time, a short pause, and backoff on errors. It contacts no listed server.
2. Saves it in a new folder, `registry-<time>/`, under
   `~/Library/Application Support/mcp-trust/census/`. The folder holds `rows.jsonl.gz`,
   written and renamed first, and `meta.json` (page count, start and end time, and a
   `complete` flag), written last. A folder without `meta.json` is not a snapshot. Each run
   has its own folder and never writes over an older one. It is refused before it fetches
   anything when that folder exists, or when a complete copy of the same registry in the current
   format has the same start second. A lock allows one run at a time.
3. Only when `complete` is true: writes `history/` inside that run folder (history, row files and the
   two-date check), then compares with the newest earlier complete copy and writes
   `changes-<time>.md`.

A read that stops early is marked `complete: false`. It is never rebuilt, never checked
and never compared. The next run starts from page one in a new folder.

Exit codes: 0 done, 2 wrong command line, 3 incomplete read, 4 a compared date is outside the 3 percent tolerance
(`compare`), 5 refused input or an unusable folder, 6 another read is running.

A history is written completely into a working folder next to the output
(`<out>.building-<pid>-<n>`), and that whole folder is renamed onto the output in one step. The
output must not exist or must be an empty folder (not a link, not the current folder). The rename
refuses a folder that is not empty, so a file that appears there meanwhile is never replaced and two
runs cannot mix their histories. The only thing a run ever removes is its own working folder, and
only when that run fails. A run that is killed leaves its working folder: `build` names such
folders (exact name, owner process no longer running) so they can be deleted by hand.
A run that is killed while it writes the change note leaves `changes-<read>.md.tmp-<pid>`, and the
next `weekly` run names that file in the same way.
Nothing here deletes anything the run did not create.
The output says how many unfinished reads (folders that
are empty or hold only `rows.jsonl.gz.part`) can be deleted by hand. If the registry asks for a wait longer than a minute,
the run stops as incomplete and says how long to wait. A run is marked incomplete when more
than 1% of entries are unusable, or when the same server version shows up twice with
different content. It is also incomplete when a page has another number of entries than it says,
or when more than 1% of the names, or of the versions, in the newest earlier copy that can be read
are gone. The registry keeps deleted servers in its list, so both normally stay. The earlier copy
then remains the one to compare with.

A read is also incomplete when more than 1% of its names, or of its versions, have no usable publish
time: missing, unreadable, before 2025 or later than the moment the page was read. The history
leaves such servers out, so the note would call them "names that left". The 1% is chosen to match
the other limits. It leaves a normal read a lot of room: on December 25, 2026, none of 405,445
versions and none of 108,435 names lacked a time. The `build` command prints how many times it could
not use in a saved copy as `version_dates_ignored`. If the job stops on this, check this Mac's clock
and run again.

The earlier copy is chosen once, before anything is fetched. A copy is passed over only when its own
`meta.json` says why: another registry, an older format or an incomplete read. Anything else that
looks like a copy and cannot be used is named, and so is an entry that cannot be opened to look. If a
start lies in the future, check this Mac's clock before you move the copy. The rows are
opened from the newest copy on until one can be read, so damage in an older copy is not noticed.
When there are copies and none can be used, the job stops before it fetches anything (exit 5),
because nothing could check the new read: move what is named to another folder and run again. When
the chosen copy is moved or changed before the note is written, the job stops with a message and
writes no note.

Copies made before this rule (format 3) can still be read, but nothing is checked
against them: the first complete read in format 4 starts the comparison, and its note says "No
comparison yet". If the registry really dropped the names, move the older copies to another folder
and read again.

## Try it by hand

    uv run --no-sync python scripts/registry_history.py weekly

A full read takes about 40 minutes. If it is stopped, run it again; it starts from page one.

The job prints the two-date comparison (ours against the other tracker's, with the tolerance)
but never fails on it. Exit code 4 belongs to the `compare` command only.

There is no overall time limit for a run (every request has its own). A stuck run holds the
folder lock until it is stopped, and the next run then says that another read is using the
folder (exit 6). Stop the stuck process, then run again.

If the newest earlier copy cannot be read, the job says so and takes the one before. If
the copy it takes, or an older one in the current format, has no history, that copy is named with the
`build` command to make one. Copies in format 3 are not named; `build` still works on them.

## How much space it uses

Each weekly copy is about 11 MB of compressed rows plus its history folder (about 7 MB), so
roughly 18 MB a week and 0.9 GB a year. Nothing is removed: old copies and folders stay
until you delete them by hand.

## Turn it on (changes this Mac)

Use a stable checkout with dependencies installed (`make setup`).

    cd /path/to/mcp-trust
    sed -e "s#__UV__#$(command -v uv)#" -e "s#__REPO__#$PWD#" -e "s#__HOME__#$HOME#" \
      deploy/launchd/com.mcp-trust.registry-history.plist.template \
      > ~/Library/LaunchAgents/com.mcp-trust.registry-history.plist
    plutil -lint ~/Library/LaunchAgents/com.mcp-trust.registry-history.plist
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.mcp-trust.registry-history.plist

It runs on Sundays at 04:30 local time (or at the next wake). Log:
`~/Library/Logs/mcp-trust-registry-history.log`.

How the last run ended is in `~/Library/Application Support/mcp-trust/registry-history-receipt.json`
(`observed_at`, `completed`, `exit_code`), so a monitor can tell a failed or missing run even after a
restart. After a hard kill, or if the job cannot start at all, the file stays as it was and only
gets older: treat one older than 9 days as a missed run.

To start a run now that also writes this file: `launchctl kickstart
gui/$(id -u)/com.mcp-trust.registry-history`. The command under "Try it by hand" does not write it.

## Turn it off

    launchctl bootout gui/$(id -u)/com.mcp-trust.registry-history
    rm ~/Library/LaunchAgents/com.mcp-trust.registry-history.plist

## Build the page

    uv run --no-sync python scripts/registry_history.py page \
      --data "$HOME/Library/Application Support/mcp-trust/census/<run folder>/history" --out site

This writes `site/boom/` and refuses if that folder already exists, or if the output folder is
the current folder (give a new folder name). It is built in a working folder beside the site
folder (never inside it, so a killed build cannot be deployed) and renamed, so a failure leaves
nothing half-built; `page` names leftovers of a killed build. The history file is checked first;
the page checks it again and shows an error instead of an empty table. The history folder
already holds `comparison.json` (written with it by `weekly` or `build`), so the page shows the
two-date comparison, with our unit and the other tracker's unit (not confirmed), for the read
that made that history. A folder with no `history.json` is refused and `build` is named.

The page loads its own script, and the site's default policy forbids all scripts. Without the
change in `deploy/vercel.json` (the pull request that gives `/boom` a script policy of `'self'`
and leaves every other path at `'none'`) the page shows only its "Loading" notice. Deploy the
page and that change together.
