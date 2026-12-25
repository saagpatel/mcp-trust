"use strict";
// Wires the five sliders to the grading function. Only text and classes of the
// existing rows change, so an update touches 23 small nodes.
(function () {
  var F = window.Firmness;
  var data = JSON.parse(document.getElementById("firmness-data").textContent);
  var rows = {};
  Array.prototype.forEach.call(document.querySelectorAll("li.srv[data-slug]"), function (tr) { rows[tr.dataset.slug] = tr; });
  var inputs = {};
  F.DIMENSIONS.forEach(function (d) { inputs[d] = document.getElementById("w-" + d); });
  var note = document.getElementById("zero-note");
  var status = document.getElementById("live-status");
  var pending = false;

  function weights() {
    var w = {};
    F.DIMENSIONS.forEach(function (d) { w[d] = Number(inputs[d].value); });
    return w;
  }

  function render() {
    pending = false;
    var w = weights();
    var allZero = F.DIMENSIONS.every(function (d) { return w[d] === 0; });
    var changed = 0;
    F.DIMENSIONS.forEach(function (d) { document.getElementById("o-" + d).textContent = w[d].toFixed(2); });
    data.servers.forEach(function (s) {
      var tr = rows[s.slug];
      var cell = tr.querySelector(".now");
      var score = tr.querySelector(".score");
      var flag = tr.querySelector(".moved");
      var l = F.letter(s.dimensions, s.critical, w);
      cell.textContent = l;
      cell.className = "pill now " + (s.freshness === "FRESH" ? "g-" + l : "stale");
      score.textContent = F.danger(s.dimensions, w).toFixed(2);
      var moved = l !== s.published_grade;
      if (moved) { changed++; }
      flag.textContent = moved ? "changed from " + s.published_grade : "";
      tr.classList.toggle("is-moved", moved);
    });
    note.hidden = !allZero;
    var text = changed + " of " + data.servers.length + " letters differ from the published ones.";
    if (status.textContent !== text) { status.textContent = text; }
  }

  function schedule() {
    if (!pending) { pending = true; window.requestAnimationFrame(render); }
  }

  F.DIMENSIONS.forEach(function (d) { inputs[d].addEventListener("input", schedule); });
  document.getElementById("reset").addEventListener("click", function () {
    F.DIMENSIONS.forEach(function (d) { inputs[d].value = F.DEFAULT_WEIGHTS[d]; });
    render();
  });
  F.DIMENSIONS.forEach(function (d) { inputs[d].disabled = false; });
  document.getElementById("reset").disabled = false;
  document.getElementById("needs-js").hidden = true;
  window.__firmnessRender = render;
  render();
})();
