"use strict";
// JavaScript copy of the registry grading function and the nudge experiment.
// Python's sum() on floats is compensated (Neumaier) from 3.12 on, so danger()
// repeats that exact algorithm. Tests run this file and the Python copy on the
// same inputs and require identical letters.
(function (root) {
  var DIMENSIONS = ["file_access", "network_access", "shell_execution", "destructive", "exfiltration"];
  var LETTERS = ["A", "B", "C", "D", "F"];
  var BANDS = [[2.0, "A"], [3.5, "B"], [5.0, "C"], [7.5, "D"]];
  var CAP = "D";
  var DEFAULT_WEIGHTS = { file_access: 1.2, network_access: 1.0, shell_execution: 2.0, destructive: 0.3, exfiltration: 0.4 };

  function num(value, what, low, high) {
    if (typeof value !== "number" || !isFinite(value) || value < low || (high !== undefined && value > high)) {
      throw new Error(what + " is invalid");
    }
    return value;
  }

  function compensatedSum(items) {
    var f = 0.0, c = 0.0;
    for (var i = 0; i < items.length; i++) {
      var x = items[i];
      var t = f + x;
      if (Math.abs(f) >= Math.abs(x)) { c += (f - t) + x; } else { c += (x - t) + f; }
      f = t;
    }
    if (c !== 0 && isFinite(c)) { f += c; }
    return f;
  }

  function danger(dims, weights) {
    var terms = [];
    for (var i = 0; i < DIMENSIONS.length; i++) {
      var d = DIMENSIONS[i];
      var v = num(dims[d], "dimension " + d, 0, 10);
      var w = num(weights[d], "weight " + d, 0);
      terms.push(w * v);
    }
    return Math.max(0.0, Math.min(10.0, compensatedSum(terms)));
  }

  function letter(dims, critical, weights) {
    if (typeof critical !== "boolean") { throw new Error("critical is invalid"); }
    var score = danger(dims, weights);
    var banded = "F";
    for (var i = 0; i < BANDS.length; i++) {
      if (score <= BANDS[i][0]) { banded = BANDS[i][1]; break; }
    }
    if (critical && LETTERS.indexOf(banded) < LETTERS.indexOf(CAP)) { return CAP; }
    return banded;
  }

  function mulberry32(seed) {
    var a = seed >>> 0;
    return function () {
      a = (a + 0x6D2B79F5) >>> 0;
      var t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function nudgedWeightSets(draws, seed, spread) {
    var rng = mulberry32(seed);
    var sets = [];
    for (var n = 0; n < draws; n++) {
      var w = {};
      for (var i = 0; i < DIMENSIONS.length; i++) {
        var d = DIMENSIONS[i];
        w[d] = DEFAULT_WEIGHTS[d] * ((1 - spread) + (2 * spread) * rng());
      }
      sets.push(w);
    }
    return sets;
  }

  function letterCounts(servers, weightSets) {
    var counts = {};
    servers.forEach(function (s) { counts[s.slug] = { A: 0, B: 0, C: 0, D: 0, F: 0 }; });
    weightSets.forEach(function (w) {
      servers.forEach(function (s) { counts[s.slug][letter(s.dimensions, s.critical, w)] += 1; });
    });
    return counts;
  }

  var api = { DIMENSIONS: DIMENSIONS, LETTERS: LETTERS, DEFAULT_WEIGHTS: DEFAULT_WEIGHTS, danger: danger, letter: letter,
    compensatedSum: compensatedSum, mulberry32: mulberry32, nudgedWeightSets: nudgedWeightSets, letterCounts: letterCounts };
  if (typeof module !== "undefined" && module.exports) { module.exports = api; } else { root.Firmness = api; }
})(typeof globalThis !== "undefined" ? globalThis : this);
