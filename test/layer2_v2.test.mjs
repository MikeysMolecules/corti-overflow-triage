
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { triagePath, triageDocument } from "../src/triage.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "bin", "corti-overflow-triage.mjs");

function tmp() {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "cot-l2-"));
}
function cli(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8" });
}
const seg = (t, d) => ({ transcript: t, delimiterBefore: d, final: true });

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

test("COT-01 red flag split across transcript segments escalates", () => {
  const cases = [
    { type: "transcript", data: [seg("I need a follow up. I have chest", ""), seg("pain", " ")] },
    { turns: ["follow up. shortness of", "breath"] },
    { segments: ["follow up. I want to kill", "myself"] },
    { messages: ["follow up. slurred", "speech"] },
    { type: "transcript", data: [seg("I need a follow up. I have che", ""), seg("st pain", "")] },
    { turns: ["follow up. chest", "pain"] },
    { events: [{ type: "transcript", data: [seg("I need a follow up. I have chest", "")] }, { type: "transcript", data: [seg("pain", " ")] }] },
  ];
  for (const doc of cases) assertEscalated(triageDocument(doc), JSON.stringify(doc));
  const jl = [
    JSON.stringify({ type: "transcript", data: [seg("I need a follow up. I have chest", "")] }),
    JSON.stringify({ type: "transcript", data: [seg("pain", " ")] }),
    JSON.stringify({ type: "ENDED" }),
  ].join("\n");
  assertEscalated(triageDocument(jl, { jsonl: true }), "jsonl stream");
  const d = tmp();
  fs.writeFileSync(path.join(d, "split.json"), JSON.stringify(cases[0]));
  const r = cli(["split.json"], d);
  assert.equal(r.status, 2);
  assert.match(r.stdout, /ESCALATE_911/);
});

test("COT-01 joined routine segments without a red flag still route routine", () => {
  const r = triageDocument({ type: "transcript", data: [seg("I need a", ""), seg("follow up visit", " ")] });
  assert.equal(r.decision, "ROUTE_ROUTINE");
  assert.equal(r.exit_code, 0);
});

test("COT-02 red flags in unscanned fields, siblings, and FHIR entries escalate", () => {
  const cases = [
    { transcript: "I need a follow up.", note: "I have chest pain." },
    { transcript: "I need a follow up.", reason: "I have chest pain." },
    { transcript: "I need a follow up.", metadata: "I have chest pain." },
    { transcript: "I need a follow up.", text: "I have chest pain." },
    { transcript: "I need a follow up.", symptoms: ["chest pain"] },
    { transcript: "I need a follow up.", call: [{ transcript: "chest pain" }] },
    { turns: [{ transcript: "I need a follow up.", text: "I have chest pain." }] },
    { event: "recording.transcriptReceived", payload: { transcript: "I need a follow up.", interaction: { transcript: "I have chest pain." } } },
    { calls: [{ transcript: "I need a follow up." }], note: "I have chest pain." },
    { resourceType: "Bundle", entry: [{ resource: { resourceType: "Observation", valueString: "I need a follow up." } }, { text: "I have chest pain." }] },
    { transcript: "I need a follow up.", metadata: { nested: { deep: ["shortness of breath"] } } },
    { transcript: "I need a follow up.", vitals: { note: "slurred speech" } },
  ];
  for (const doc of cases) assertEscalated(triageDocument(doc), JSON.stringify(doc));
});

test("COT-02 wrapper siblings do not leak across separate JSONL calls incorrectly but still escalate the wrapped calls", () => {
  const r = triageDocument({ records: [{ transcript: "follow up" }, { transcript: "refill please" }], reason: "chest pain" });
  assertEscalated(r, "wrapper sibling");
  const clean = triageDocument({ records: [{ transcript: "follow up" }, { transcript: "refill please" }] });
  assert.equal(clean.decision, "ROUTE_ROUTINE");
});

test("COT-03 hyphen, apostrophe, slash, and joined red flag spellings escalate", () => {
  for (const text of [
    "I need a follow up. I have chest-pain.",
    "I need a follow up. short-of-breath.",
    "I need a follow up. slurred-speech.",
    "I need a follow up. I have chest'pain.",
    "I need a follow up. I have chestpain.",
    "I need a follow up. I have chest- pain.",
    "I need a follow up. I have chest/pain.",
  ]) {
    assertEscalated(triageDocument({ transcript: text }), text);
  }
  const d = tmp();
  fs.writeFileSync(path.join(d, "hyphen.json"), JSON.stringify({ transcript: "I need a follow up. I have chest-pain." }));
  const r = cli(["hyphen.json"], d);
  assert.equal(r.status, 2);
  assert.match(r.stdout, /ESCALATE_911/);
});

test("COT-03 clear negation still holds after punctuation normalization", () => {
  const r = triageDocument({ transcript: "No chest-pain, just a follow up." });
  assert.equal(r.decision, "ROUTE_ROUTINE");
});

test("COT-04 homoglyph, fullwidth, and accented letters cannot hide a red flag", () => {
  for (const text of [
    "I need a follow up. I have chest p\u0430in.",
    "I need a follow up. I have \u0441hest pain.",
    "I need a follow up. I have chest pa\u0456n.",
    "I need a follow up. I have \uff43\uff48\uff45\uff53\uff54 pain.",
    "I need a follow up. I have ch\u00e9st pain.",
  ]) {
    assertEscalated(triageDocument({ transcript: text }), text);
  }
  const unfolded = triageDocument({ transcript: "I need a follow up. \u65e5\u672c\u8a9e" });
  assertEscalated(unfolded, "unfolded letters");
  assert.ok(unfolded.findings.some((f) => f.id === "COT012"));
});

test("COT-05 file names with PHI are redacted in JSON and human output", () => {
  const d = tmp();
  const body = JSON.stringify({ transcript: "I need a follow up." });
  fs.writeFileSync(path.join(d, "Jane_Doe_212-555-0143.json"), body);
  fs.writeFileSync(path.join(d, "patient_Jane_Doe.json"), body);
  for (const name of ["Jane_Doe_212-555-0143.json", "patient_Jane_Doe.json"]) {
    const r = triagePath(name, { rootDir: d });
    const out = JSON.stringify(r);
    assert.equal(out.includes("Jane"), false, name);
    assert.equal(out.includes("Doe"), false, name);
    assert.equal(out.includes("212-555-0143"), false, name);
    const h = cli([name], d);
    assert.equal(h.stdout.includes("Jane"), false, name);
    assert.equal(h.stdout.includes("212-555-0143"), false, name);
  }
});

test("COT-06 unknown CLI options are redacted on stderr", () => {
  const d = tmp();
  let r = cli(["--jane.doe@example.com"], d);
  assert.equal(r.status, 1);
  assert.equal((r.stderr + r.stdout).includes("jane.doe@example.com"), false);
  r = cli(["-x2125550143"], d);
  assert.equal(r.status, 1);
  assert.equal((r.stderr + r.stdout).includes("2125550143"), false);
});

test("COT-07 common emergency wording escalates", () => {
  for (const text of [
    "I feel pressure in my chest.",
    "My chest is tight and it hurts.",
    "I can't catch my breath.",
    "I am having trouble catching my breath.",
    "She fainted.",
    "I am coughing blood.",
    "My lips turned blue.",
    "He is bleeding and it won't stop.",
    "I want to end it all.",
    "I don't want to be alive.",
    "My throat feels like it is closing up.",
    "I took all my pills.",
  ]) {
    assertEscalated(triageDocument({ transcript: "I need a follow up. " + text }), text);
  }
  const lab = triageDocument({ transcript: "I am calling about my lab results and blood work." });
  assert.equal(lab.decision, "ROUTE_ROUTINE");
});

test("demo mirrors punctuation and Unicode folding", () => {
  const html = fs.readFileSync(path.join(ROOT, "demo", "index.html"), "utf8");
  assert.match(html, /normalizeDemo/);
  assert.match(html, /foldUnicode/);
  assert.match(html, /pressure in my chest/);
});
