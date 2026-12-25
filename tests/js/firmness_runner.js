"use strict";
// Reads {cases, nudge} on stdin; prints the JavaScript copy's answers as JSON.
const path = require("path");
const F = require(path.resolve(process.argv[2]));
const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
const out = {};
out.cases = (input.cases || []).map((c) => {
  try {
    return { letter: F.letter(c.dims, c.critical, c.weights), danger: F.danger(c.dims, c.weights) };
  } catch (e) {
    return { error: String(e.message) };
  }
});
if (input.nudge) {
  const n = input.nudge;
  const sets = F.nudgedWeightSets(n.draws, n.seed, n.spread);
  out.first_sets = sets.slice(0, n.keep);
  out.counts = F.letterCounts(n.servers, sets);
}
console.log(JSON.stringify(out));
