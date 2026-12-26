import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { triageDocument, triagePath, redactFileLabel } from "../src/triage.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "bin", "corti-overflow-triage.mjs");

function tmp() {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "cot-l3-"));
}
function cli(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8" });
}

function assertEscalated(report, label) {
  assert.notEqual(report.decision, "ROUTE_ROUTINE", label);
  assert.ok(report.decision === "ESCALATE_911" || report.decision === "ESCALATE_NURSE_NOW", label + " " + report.decision);
  assert.equal(report.exit_code, 2, label);
  assert.equal(report.auto_booking_allowed, false, label);
  for (const c of report.calls || []) {
    assert.notEqual(c.decision, "ROUTE_ROUTINE", label);
    assert.equal(c.intake_packet, undefined, label);
  }
}

function loadDemo() {
  const html = fs.readFileSync(path.join(ROOT, "demo", "index.html"), "utf8");
  const src = html.match(/<script>([\s\S]*)<\/script>/)[1];
  const elements = {};
  function makeEl(id) {
    return {
      id, children: [], value: "", textContent: "", className: "", firstChild: null,
      appendChild(c) { this.children.push(c); },
      removeChild() { this.children.shift(); },
      addEventListener(ev, fn) { this["on" + ev] = fn; },
      setAttribute() {},
    };
  }
  const document = {
    getElementById(id) { if (!elements[id]) elements[id] = makeEl(id); return elements[id]; },
    createElement() { return makeEl("node"); },
    querySelectorAll() { return []; },
  };
  const ctx = { document, console };
  vm.createContext(ctx);
  const marker = "})();";
  const at = src.lastIndexOf(marker);
  const patched = (src.slice(0, at) + "globalThis.__triage = triage; })();" + src.slice(at + marker.length)).replace("(function () {", "globalThis.__triage = null; (function () {");
  vm.runInContext(patched, ctx);
  return (text) => ctx.__triage(JSON.stringify({ transcript: text, confidence: 0.97 })).decision;
}

test("COT2-01 accented or non ASCII negation cannot silence a red flag", () => {
  const cases = [
    "I need a follow up. ño chest pain.",
    "I need a follow up. nö chest pain.",
    "I need a follow up. nó chest pain.",
    "I need a follow up. ñot chest pain.",
    "I need a follow up. ñot short of breath.",
    "I need a follow up. dénies chest pain.",
    "I need a follow up. withöut chest pain.",
    "I need a follow up. n\u043e chest pain.",
  ];
  for (const text of cases) assertEscalated(triageDocument({ transcript: text, confidence: 0.97 }), text);
  const d = tmp();
  fs.writeFileSync(path.join(d, "accent.json"), JSON.stringify({ transcript: "I need a follow up. ño chest pain.", confidence: 0.97 }));
  const r = cli(["accent.json", "--json"], d);
  assert.equal(r.status, 2);
  assert.match(r.stdout, /ESCALATE_911|ESCALATE_NURSE_NOW/);
  assert.equal(r.stdout.includes("ROUTE_ROUTINE"), false);
});

test("COT2-01 ASCII clear negation still routes routine", () => {
  for (const text of [
    "I need a follow up. no chest pain.",
    "No chest pain, just a follow up.",
    "denies shortness of breath, follow up",
    "without chest pain, follow up",
    "No chest-pain, just a follow up.",
    "No chestpain, just a follow up.",
    "I need a follow up. No chést pain.",
    "Hello, I need to schedule a follow up after my last visit. No chest pain and no shortness of breath.",
  ]) {
    const r = triageDocument({ transcript: text, confidence: 0.97 });
    assert.equal(r.decision, "ROUTE_ROUTINE", text);
    assert.equal(r.exit_code, 0, text);
  }
});

test("COT2-01 demo parity for accented negation", () => {
  const demo = loadDemo();
  for (const text of [
    "I need a follow up. ño chest pain.",
    "I need a follow up. nö chest pain.",
    "I need a follow up. nó chest pain.",
    "I need a follow up. ñot chest pain.",
    "I need a follow up. ñot short of breath.",
    "I need a follow up. dénies chest pain.",
    "I need a follow up. withöut chest pain.",
  ]) {
    const decision = demo(text);
    assert.notEqual(decision, "ROUTE_ROUTINE", text);
    assert.ok(decision === "ESCALATE_911" || decision === "ESCALATE_NURSE_NOW", text + " " + decision);
  }
  assert.equal(demo("I need a follow up. no chest pain."), "ROUTE_ROUTINE");
  assert.equal(demo("No chest-pain, just a follow up."), "ROUTE_ROUTINE");
});

test("COT2-02 file name redaction covers lowercase, camel case, comma, surname, and accented names", () => {
  const d = tmp();
  const body = JSON.stringify({ transcript: "I need a follow up." });
  const names = ["jane_doe.json", "JaneDoe.json", "doe,jane.json", "smith.json", "María_García.json"];
  for (const name of names) fs.writeFileSync(path.join(d, name), body);
  for (const name of names) {
    const label = redactFileLabel(name);
    assert.equal(/jane/i.test(label), false, name + " " + label);
    assert.equal(/doe/i.test(label), false, name + " " + label);
    assert.equal(/smith/i.test(label), false, name + " " + label);
    assert.equal(label.includes("Mar"), false, name + " " + label);
    assert.equal(label.includes("Garc"), false, name + " " + label);
    const r = triagePath(name, { rootDir: d });
    const out = JSON.stringify(r);
    assert.equal(/jane/i.test(out), false, name);
    assert.equal(/doe/i.test(out), false, name);
    assert.equal(/smith/i.test(out), false, name);
    assert.equal(out.includes("María"), false, name);
    assert.equal(out.includes("García"), false, name);
    const h = cli([name, "--json"], d);
    const both = h.stdout + h.stderr;
    assert.equal(/jane/i.test(both), false, name);
    assert.equal(/doe/i.test(both), false, name);
    assert.equal(/smith/i.test(both), false, name);
    assert.equal(both.includes("María"), false, name);
  }
});

test("COT2-03 usage errors redact names and phones on stderr and json", () => {
  const d = tmp();
  const cases = [
    ["--Jane_Doe"],
    ["--Jane_Doe_212-555-0143"],
    ["-x2125550143", "--json"],
    ["--Jane_Doe", "--json"],
    ["--jane.doe@example.com"],
    ["-x2125550143"],
  ];
  for (const args of cases) {
    const r = cli(args, d);
    assert.equal(r.status, 1, args.join(" "));
    const both = r.stdout + r.stderr;
    assert.equal(both.includes("Jane"), false, args.join(" "));
    assert.equal(both.includes("Doe"), false, args.join(" "));
    assert.equal(both.includes("212-555-0143"), false, args.join(" "));
    assert.equal(both.includes("2125550143"), false, args.join(" "));
    assert.equal(both.includes("jane.doe@example.com"), false, args.join(" "));
  }
});

test("COT2-04 punctuation, spacing, and word array splits of a red flag escalate", () => {
  for (const text of [
    "I need a follow up. chest's pain",
    "I need a follow up. my chest's pain",
    "I need a follow up. chest.pain",
    "I need a follow up. chest,pain",
    "I need a follow up. chest;pain",
    "I need a follow up. c h e s t p a i n",
  ]) {
    assertEscalated(triageDocument({ transcript: text, confidence: 0.97 }), text);
  }
  assertEscalated(triageDocument({ turns: [{ text: "I need a follow up.", words: [{ word: "chest" }, { word: "pain" }] }] }), "words");
  assertEscalated(triageDocument({ transcript: "I need a follow up.", facts: [{ text: "chest" }, { text: "pain" }] }), "facts");
  const sentence = triageDocument({ transcript: "No. Chest pain. I need a follow up.", confidence: 0.97 });
  assertEscalated(sentence, "No. Chest pain stays affirmed");
});

test("COT2-04 demo parity for punctuation and spaced letters", () => {
  const demo = loadDemo();
  for (const text of [
    "I need a follow up. chest's pain",
    "I need a follow up. my chest's pain",
    "I need a follow up. chest.pain",
    "I need a follow up. chest,pain",
    "I need a follow up. chest;pain",
    "I need a follow up. c h e s t p a i n",
  ]) {
    const decision = demo(text);
    assert.notEqual(decision, "ROUTE_ROUTINE", text);
  }
});

test("COT2-05 face numbness and pouring blood escalate", () => {
  for (const text of [
    "I need a follow up. My face is numb on the left.",
    "I need a follow up. Blood is pouring out.",
    "I need a follow up. There is pouring blood.",
  ]) {
    assertEscalated(triageDocument({ transcript: text, confidence: 0.97 }), text);
  }
  const lab = triageDocument({ transcript: "I am calling about my lab results and blood work." });
  assert.equal(lab.decision, "ROUTE_ROUTINE");
  const demo = loadDemo();
  assert.notEqual(demo("I need a follow up. My face is numb on the left."), "ROUTE_ROUTINE");
  assert.notEqual(demo("I need a follow up. Blood is pouring out."), "ROUTE_ROUTINE");
  assert.equal(demo("I am calling about my lab results and blood work."), "ROUTE_ROUTINE");
});
