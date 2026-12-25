"use strict";
// Runs the replay page's own script against a built page folder, with a small stand-in for
// the browser. Prints the numbers that every week shows, and what a click on them opens.
const fs = require("fs");
const path = require("path");
const site = path.resolve(process.argv[2]);
const openWeeks = new Set(JSON.parse(process.argv[3]));

class Element {
  constructor(tag) {
    Object.assign(this, { tag, kids: [], text: "", dataset: {}, style: {}, attributes: {}, on: {}, hidden: false, className: "" });
  }
  get textContent() { return this.text + this.kids.map((kid) => (typeof kid === "string" ? kid : kid.textContent)).join(""); }
  set textContent(value) { this.text = String(value); this.kids = []; }
  append(...kids) {
    this.kids = this.kids.filter((kid) => !kids.includes(kid));
    this.kids.push(...kids);
  }
  replaceChildren(...kids) { this.text = ""; this.kids = kids; }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(name, run) { this.on[name] = run; }
  querySelector(tag) { return (this[tag] ??= new Element(tag)); }
  contains() { return false; }
  closest() { return null; }
  focus() {}
  scrollIntoView() {}
  getContext() { return new Proxy({}, { get: () => () => {}, set: () => true }); }
}

const byId = {};
const document = {
  documentElement: new Element("html"),
  activeElement: null,
  getElementById: (id) => (byId[id] ??= new Element(id)),
  createElement: (tag) => new Element(tag),
  querySelector: () => null,
  contains: () => false,
};
document.getElementById("bubbles").clientWidth = 600;
const window = { devicePixelRatio: 1 };
const matchMedia = () => ({ matches: false, addEventListener() {} });
const getComputedStyle = () => ({ getPropertyValue: () => "50%" });
class ResizeObserver { observe() {} }
const fetch = async (url) => {
  const file = path.join(site, url);
  return { ok: fs.existsSync(file), status: 404, json: async () => JSON.parse(fs.readFileSync(file, "utf8")) };
};

const number = (element) => Number(element.textContent.replaceAll(",", ""));
// What a person sees: exactly one of the elements, the others hidden.
function visible(elements) {
  const seen = elements.filter((element) => !element.hidden);
  if (seen.length !== 1) throw new Error(`${seen.length} elements are visible where one number belongs`);
  const spoken = seen[0].attributes["aria-label"] ?? seen[0].textContent;
  if (spoken.split(" ")[0] !== seen[0].textContent) throw new Error(`${spoken} is read out for ${seen[0].textContent}`);
  return seen[0];
}
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

async function opened(button) {
  button.on.click();
  // The file is read in a few steps; the title says when it is there.
  for (let i = 0; i < 1000 && byId["rows-title"].textContent === "Loading rows..."; i += 1) await settle();
  while (!byId["rows-more"].hidden) byId["rows-more"].onclick();
  if (byId.rows.hidden) throw new Error("the opened list is hidden");
  const names = byId["rows-list"].kids.map((item) => item.kids[0].textContent);
  return { title: byId["rows-title"].textContent, names };
}

async function main() {
  const names = ["document", "window", "matchMedia", "getComputedStyle", "ResizeObserver", "fetch", "requestAnimationFrame"];
  const script = new Function(...names, fs.readFileSync(path.join(site, "boom", "replay.js"), "utf8"));
  script(document, window, matchMedia, getComputedStyle, ResizeObserver, fetch, () => {});
  for (let i = 0; i < 1000 && !byId.when; i += 1) await settle();
  if (!byId.error?.hidden && byId.error?.textContent) throw new Error(byId.error.textContent);
  const weeks = [];
  for (let k = 0; k < window.__replay.frames(); k += 1) {
    window.__replay.setWeek(k);
    window.__replay.render();
    const total = ["total", "arrived", "left"].map((id) => number(visible(byId[id].kids)));
    const rows = [];
    for (const row of byId.top.tbody.kids.filter((tr) => !tr.hidden)) {
      const [label, ...cells] = row.kids;
      const seen = cells.map((cell) => visible(cell.kids));
      const shown = { label: label.textContent, numbers: seen.map(number), opened: [] };
      if (openWeeks.has(k)) for (const element of seen) shown.opened.push(element.tag === "button" ? await opened(element) : null);
      rows.push(shown);
    }
    const headline = [];
    if (openWeeks.has(k)) for (const id of ["arrived", "left"]) headline.push(await opened(byId[id].kids[0]));
    weeks.push({ total, headline, rows, text: ["when", "span", "last-step"].map((id) => byId[id].textContent) });
  }
  process.stdout.write(JSON.stringify(weeks));
}
main().catch((error) => { console.error(error); process.exit(1); });
