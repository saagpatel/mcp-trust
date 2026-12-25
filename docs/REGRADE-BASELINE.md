# July baseline and what each count means

The public grades were made on 2026-07-04. The snapshot records MCPAudit 2.4.0
for every entry. At the freeze, the refresh lock resolved 2.7.0, so the grades and the lock
already disagreed about the scanner. This page freezes what was published so any
later change can be compared with it.

## Proof that the 23 letters reproduce

`catalog_snapshot.json` keeps, for each entry, five dimension scores and the
list of findings with severities. Those are the inputs of `core/grading.py`.
`python -m mcp_trust.regrade.baseline check` (from a source checkout only; it reads files that are not in the wheel) rebuilds a `RiskSummary` from them
for all 23 entries, runs the real `grade()` and `danger_score()`, and compares
letter and score with the published values. All 23 match. The frozen copy is
`docs/regrade/baseline-2026-07.json`. Tests recompute from that file too, so
the baseline still stands after the snapshot is replaced.

## The counts

| Number | Meaning | Where it comes from |
|---|---|---|
| 31 | Entries in the seed catalog. Also the policy denominator. | `seed_servers.json`, `refresh_policy.json` |
| 23 | Entries with a published grade in the snapshot. | `catalog_snapshot.json` |
| 8 | Entries with no published grade. 31 = 23 + 8. | union of the two lists below |
| 4 | Entries in `masked-grades.json`: operator-masked, grade withheld. | `masked-grades.json` |
| 8 | Entries with a "keep masked" disposition. It includes the 4 above and 4 more whose results are withheld. | `refresh_disposition_policy.json` |
| 22 | Policy-eligible for a container rescan ("scannable"). | `refresh_policy.json` |
| 9 | Policy-excluded ("blocked"): 8 archived upstream servers and one Microsoft preview server. 22 + 9 = 31. | `refresh_policy.json` |
| 18 | Published and scannable. | 22 minus the 4 scannable entries that are withheld |
| 5 | Published and blocked: archived, unsupported upstream servers. Four of them also need credentials. 18 + 5 = 23. | `refresh_policy.json` |

So the "22 eligible and 9 excluded" of the program document splits the
**seed** by whether a container scan is allowed. It does not say how many are
published. The 23 and the 8 split the same 31 by whether a grade is shown.

For the regrade this means: 18 published entries can be rescanned in a
container. The other 5 published entries (archived and unsupported, four also credential-dependent) get a
"not tested" row with that reason unless the operator decides otherwise. The 8
withheld entries stay withheld and do not appear in any new table or data file.

## Notes for readers of the data

- Six entries never changed letter under 20,000 weight nudges: Adeu, Raven,
  Basic Memory, the AWS knowledge base server, git and time. The firmness page
  shows all 23, and tests run the Python and JavaScript grading copies on the
  same inputs.
- No published entry is held down by the critical cap today. Every entry with a
  critical finding already scores F. The cap matters only when weights or findings change.
- `danger_score` in the snapshot is rounded to two decimals. Letters come from
  the unrounded value.
