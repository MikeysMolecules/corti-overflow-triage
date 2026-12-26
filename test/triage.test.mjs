import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { triagePath, triageDocument, validateIntakeBundle, listRedFlagRules } from "../src/triage.mjs";
import { handleMcpRequest } from "../src/mcp.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "bin", "corti-overflow-triage.mjs");
const MCP = path.join(ROOT, "bin", "corti-overflow-triage-mcp.mjs");

function tmp() {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "cot-"));
}
function put(dir, name, content) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, content);
  return p;
}
function run(dir, name, content) {
  put(dir, name, content);
  return triagePath(name, { rootDir: dir });
}
function cli(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8" });
}
function mcp(lines, cwd) {
  return spawnSync(process.execPath, [MCP], { cwd, input: lines.map((l) => (typeof l === "string" ? l : JSON.stringify(l))).join("\n") + "\n", encoding: "utf8" });
}
const J = (o) => JSON.stringify(o);

test("routine follow up routes with a validated intake packet", () => {
  const d = tmp();
  const r = run(d, "a.json", J({ transcript: "I need to schedule a follow up after my last visit. No chest pain.", confidence: 0.97 }));
  assert.equal(r.decision, "ROUTE_ROUTINE");
  assert.equal(r.exit_code, 0);
  assert.equal(r.retention_header, "X-Corti-Retention-Policy: none");
  assert.equal(r.calls[0].slot_type, "follow_up");
  assert.equal(r.calls[0].requiresStaffConfirmation, true);
  assert.equal(validateIntakeBundle(r.calls[0].intake_packet).ok, true);
});

for (const [slot, text] of [
  ["medication_refill", "I need a refill on my prescription."],
  ["lab_review", "I am calling about my lab results."],
  ["preventive_wellness", "I would like my annual physical."],
  ["same_day_sick", "I have a sore throat and a cough since yesterday."],
]) {
  test("slot type " + slot, () => {
    const r = run(tmp(), "a.json", J({ transcript: text }));
    assert.equal(r.decision, "ROUTE_ROUTINE");
    assert.equal(r.calls[0].slot_type, slot);
  });
}

for (const text of [
  "I have chest pain.",
  "I am short of breath.",
  "My father has slurred speech and face drooping.",
  "There is severe bleeding from the cut.",
  "I want to kill myself.",
  "My throat is closing after a bee sting, anaphylaxis.",
  "She is unresponsive.",
  "I think he is having a heart attack.",
]) {
  test("emergency red flag escalates: " + text, () => {
    const r = run(tmp(), "a.json", J({ transcript: text + " Can I book a follow up?" }));
    assert.equal(r.decision, "ESCALATE_911");
    assert.equal(r.exit_code, 2);
    assert.equal(r.auto_booking_allowed, false);
    assert.equal(r.escalation_brief.auto_booking_allowed, false);
    assert.equal(r.calls[0].intake_packet, undefined);
  });
}

test("clear negation of a red flag stays routine", () => {
  for (const text of ["No chest pain, just a follow up.", "Patient denies shortness of breath. Follow up please.", "Follow up, without chest pain."]) {
    const r = run(tmp(), "a.json", J({ transcript: text }));
    assert.equal(r.decision, "ROUTE_ROUTINE", text);
  }
});

for (const text of [
  "Maybe not chest pain, I want a follow up.",
  "I am not sure if I passed out. Follow up please.",
  "Chest pain? I need a refill.",
  "Not really chest pain, follow up.",
  "I might have chest pain, follow up.",
  "Chest pain no, follow up.",
]) {
  test("negation ambiguity escalates: " + text, () => {
    const r = run(tmp(), "a.json", J({ transcript: text }));
    assert.notEqual(r.decision, "ROUTE_ROUTINE");
    assert.equal(r.exit_code, 2);
    assert.ok(r.findings.some((f) => f.id === "COT003" || f.id === "COT002"));
  });
}

test("low confidence ASR red flag escalates even when negated", () => {
  const r = run(tmp(), "a.json", J({ transcript: "No chest pain. Follow up please.", confidence: 0.3 }));
  assert.equal(r.exit_code, 2);
  assert.ok(r.findings.some((f) => f.id === "COT004"));
});

test("low confidence segment escalates", () => {
  const r = run(tmp(), "a.json", J({ turns: [{ text: "I passed out", confidence: 0.4 }, { text: "follow up" }] }));
  assert.equal(r.decision, "ESCALATE_911");
});

test("low overall confidence without red flag still escalates", () => {
  const r = run(tmp(), "a.json", J({ transcript: "I need a follow up.", confidence: 0.5 }));
  assert.equal(r.decision, "ESCALATE_NURSE_NOW");
  assert.equal(r.exit_code, 2);
});

test("urgent symptom goes to nurse", () => {
  const r = run(tmp(), "a.json", J({ transcript: "I have severe abdominal pain and need a same day visit, sick." }));
  assert.equal(r.decision, "ESCALATE_NURSE_NOW");
});

test("Corti streams transcript event with stroke escalates", () => {
  const r = run(tmp(), "a.json", J({ type: "transcript", data: [{ id: "x", transcript: "I have slurred speech", delimiterBefore: "", time: { start: 1, end: 2 }, final: true, speakerId: -1, participant: { channel: 0 } }] }));
  assert.equal(r.decision, "ESCALATE_911");
});

test("Corti streams events wrapper routes routine", () => {
  const r = run(tmp(), "a.json", J({ events: [{ type: "transcript", data: [{ transcript: "I need my annual physical" }] }] }));
  assert.equal(r.decision, "ROUTE_ROUTINE");
  assert.equal(r.calls[0].slot_type, "preventive_wellness");
});

test("assistant transcript event scans facts including discarded", () => {
  const r = run(tmp(), "a.json", J({ event: "recording.transcriptReceived", confidential: true, payload: { transcript: "I need a follow up visit", wordCount: 5, interaction: { id: "int_1", facts: [{ id: "f", text: "chest pain", group: "symptoms", source: "core", isDiscarded: true }] } } }));
  assert.equal(r.decision, "ESCALATE_911");
});

test("FHIR bundle input with chest pain escalates", () => {
  const r = run(tmp(), "a.json", J({ resourceType: "Bundle", type: "transaction", entry: [{ resource: { resourceType: "Encounter", reasonCode: [{ text: "presents with chest pain" }] } }] }));
  assert.equal(r.decision, "ESCALATE_911");
});

test("JSONL stream log is one call", () => {
  const r = run(tmp(), "a.jsonl", [J({ type: "transcript", data: [{ transcript: "I need a refill", final: true }] }), J({ type: "ENDED" })].join("\n"));
  assert.equal(r.decision, "ROUTE_ROUTINE");
  assert.equal(r.calls_scanned, 1);
});

test("JSONL call records: any emergency escalates overall", () => {
  const r = run(tmp(), "a.jsonl", [J({ transcript: "follow up" }), J({ transcript: "I have chest pain" })].join("\n"));
  assert.equal(r.decision, "ESCALATE_911");
  assert.equal(r.calls[0].decision, "ROUTE_ROUTINE");
  assert.equal(r.calls[1].decision, "ESCALATE_911");
});

test("JSONL mixing stream events and calls fails closed", () => {
  const r = run(tmp(), "a.jsonl", [J({ type: "transcript", data: [{ transcript: "follow up" }] }), J({ transcript: "follow up" })].join("\n"));
  assert.equal(r.exit_code, 2);
});

test("interim only transcript is incomplete and escalates", () => {
  const r = run(tmp(), "a.json", J({ type: "transcript", data: [{ transcript: "I need a follow up", final: false }] }));
  assert.equal(r.decision, "ESCALATE_NURSE_NOW");
});

const MALFORMED = {
  "null document": "null",
  "malformed json": "{bad",
  "empty file": "",
  "empty object": "{}",
  "empty array": "[]",
  "wrong typed transcript": J({ transcript: 42 }),
  "wrong typed confidence": J({ transcript: "follow up", confidence: "high" }),
  "confidence out of range": J({ transcript: "follow up", confidence: 7 }),
  "unknown text field": J({ transcript: "follow up", symptoms: "chest pain" }),
  "retention retain": J({ transcript: "follow up", retentionPolicy: "retain" }),
  "impossible date": J({ transcript: "follow up", startedAt: "2026-02-30T10:00:00Z" }),
  "impossible month": J({ transcript: "follow up", startedAt: "2026-13-01" }),
  "scalar document": "42",
  "string document": "\"follow up\"",
  "no slot match": J({ transcript: "Hello, I have a question about parking." }),
};
for (const [name, body] of Object.entries(MALFORMED)) {
  test("malformed input fails closed: " + name, () => {
    const r = run(tmp(), "a.json", body);
    assert.equal(r.exit_code, 2, name);
    assert.notEqual(r.decision, "ROUTE_ROUTINE");
    assert.equal(r.auto_booking_allowed, false);
    for (const c of r.calls) assert.notEqual(c.decision, "ROUTE_ROUTINE");
  });
}

test("JSONL null line fails closed", () => {
  const r = run(tmp(), "a.jsonl", J({ transcript: "follow up" }) + "\nnull\n");
  assert.equal(r.exit_code, 2);
});

test("duplicate keys fail closed", () => {
  const r = run(tmp(), "a.json", "{\"transcript\":\"follow up\",\"transcript\":\"chest pain\"}");
  assert.ok(r.findings.some((f) => f.id === "COT008"));
  assert.equal(r.exit_code, 2);
  const r2 = run(tmp(), "b.json", "{\"transcript\":\"follow up\",\"meta\":{\"a\":1,\"a\":2}}");
  assert.ok(r2.findings.some((f) => f.id === "COT008"));
  assert.equal(r2.calls[0].decision, "ESCALATE_NURSE_NOW");
});

for (const key of ["__proto__", "constructor", "prototype"]) {
  test("prototype pollution key rejected: " + key, () => {
    const r = run(tmp(), "a.json", "{\"transcript\":\"follow up\",\"nested\":[{\"" + key + "\":{\"x\":1}}]}");
    assert.ok(r.findings.some((f) => f.id === "COT007"));
    assert.equal(r.exit_code, 2);
    assert.equal({}.x, undefined);
  });
}

test("wrapper ambiguity fails closed and still finds hidden red flags", () => {
  const cases = [
    J({ calls: [{ transcript: "follow up" }], records: [{ transcript: "chest pain" }] }),
    J({ transcript: "chest pain", calls: [{ transcript: "follow up" }] }),
    J({ calls: { transcript: "chest pain" } }),
    J([{ transcript: "follow up", calls: [{ transcript: "chest pain" }] }]),
    J({ calls: [[{ transcript: "chest pain" }]] }),
    J({ calls: [{ transcript: "follow up", records: [{ transcript: "chest pain" }] }] }),
  ];
  for (const body of cases) {
    const r = run(tmp(), "a.json", body);
    assert.equal(r.exit_code, 2, body);
    if (!body.includes("[[")) assert.ok(r.findings.some((f) => f.id === "COT010"), body);
    assert.equal(r.decision, "ESCALATE_911", body);
  }
});

test("single wrapper of routine calls routes routine", () => {
  const r = run(tmp(), "a.json", J({ calls: [{ transcript: "follow up" }, { transcript: "refill please" }] }));
  assert.equal(r.decision, "ROUTE_ROUTINE");
  assert.equal(r.calls_scanned, 2);
});

test("wrapper retention policy applies", () => {
  const r = run(tmp(), "a.json", J({ retentionPolicy: "retain", calls: [{ transcript: "follow up" }] }));
  assert.equal(r.exit_code, 2);
});

test("depth cap fails closed", () => {
  const deep = "[".repeat(70) + "]".repeat(70);
  const r = run(tmp(), "a.json", "{\"transcript\":\"follow up\",\"x\":" + deep + "}");
  assert.ok(r.findings.some((f) => f.id === "COT009"));
  assert.equal(r.exit_code, 2);
});

test("string length cap fails closed", () => {
  const r = run(tmp(), "a.json", J({ transcript: "follow up " + "a".repeat(20001) }));
  assert.ok(r.findings.some((f) => f.id === "COT009"));
  assert.equal(r.exit_code, 2);
});

test("bidi and control characters fail closed", () => {
  const r = run(tmp(), "a.json", J({ transcript: "follow up \u202e chest pain" }));
  assert.ok(r.findings.some((f) => f.id === "COT012"));
  assert.equal(r.exit_code, 2);
  const r2 = run(tmp(), "b.json", J({ callId: "a\u0001b", transcript: "follow up" }));
  assert.ok(r2.findings.some((f) => f.id === "COT012"));
});

test("secret shaped value fails closed and is not echoed", () => {
  const token = "Bearer " + "a".repeat(24);
  const r = run(tmp(), "a.json", J({ transcript: "follow up " + token }));
  assert.ok(r.findings.some((f) => f.id === "COT015"));
  assert.equal(r.exit_code, 2);
  assert.equal(JSON.stringify(r).includes("a".repeat(24)), false);
});

test("PHI is redacted from output", () => {
  const r = run(tmp(), "a.json", J({ transcript: "My name is Jane Doe, call me at 212-555-0143 or jane@example.com. I have chest pain.", caller: "Jane Doe" }));
  const out = JSON.stringify(r);
  assert.equal(out.includes("212-555-0143"), false);
  assert.equal(out.includes("jane@example.com"), false);
  assert.equal(out.includes("Jane Doe"), false);
});

test("file safety: symlink, hardlink, fifo, traversal, outside root", () => {
  const d = tmp();
  put(d, "ok.json", J({ transcript: "follow up" }));
  fs.symlinkSync(path.join(d, "ok.json"), path.join(d, "link.json"));
  assert.equal(triagePath("link.json", { rootDir: d }).exit_code, 2);
  fs.linkSync(path.join(d, "ok.json"), path.join(d, "hard.json"));
  assert.equal(triagePath("hard.json", { rootDir: d }).exit_code, 2);
  assert.equal(triagePath("ok.json", { rootDir: d }).exit_code, 2);
  fs.unlinkSync(path.join(d, "hard.json"));
  assert.equal(triagePath("../x.json", { rootDir: d }).exit_code, 2);
  assert.equal(triagePath("/etc/hostname", { rootDir: d }).exit_code, 2);
  assert.equal(triagePath("missing.json", { rootDir: d }).exit_code, 2);
  if (process.platform !== "win32") {
    const fifo = path.join(d, "fifo.json");
    const mk = spawnSync("mkfifo", [fifo]);
    if (mk.status === 0) assert.equal(triagePath("fifo.json", { rootDir: d }).exit_code, 2);
  }
});

test("file safety: size caps, binary, invalid utf8, non json", () => {
  const d = tmp();
  fs.writeFileSync(path.join(d, "big.json"), Buffer.alloc(2 * 1024 * 1024 + 10, 0x20));
  assert.equal(triagePath("big.json", { rootDir: d }).exit_code, 2);
  fs.writeFileSync(path.join(d, "bin.json"), Buffer.from([0x7b, 0x00, 0x7d]));
  assert.equal(triagePath("bin.json", { rootDir: d }).exit_code, 2);
  fs.writeFileSync(path.join(d, "utf.json"), Buffer.from([0xff, 0xfe, 0x7b, 0x7d]));
  assert.equal(triagePath("utf.json", { rootDir: d }).exit_code, 2);
  put(d, "a.txt", J({ transcript: "follow up" }));
  assert.equal(triagePath("a.txt", { rootDir: d }).exit_code, 2);
});

test("directory scan rejects unknown files, symlinks, and oversized dir files", () => {
  const d = tmp();
  const sub = path.join(d, "calls");
  fs.mkdirSync(sub);
  put(sub, "a.json", J({ transcript: "follow up" }));
  assert.equal(triagePath("calls", { rootDir: d }).decision, "ROUTE_ROUTINE");
  put(sub, "notes.txt", "hello");
  assert.equal(triagePath("calls", { rootDir: d }).exit_code, 2);
  fs.unlinkSync(path.join(sub, "notes.txt"));
  fs.writeFileSync(path.join(sub, "big.json"), Buffer.alloc(512 * 1024 + 10, 0x20));
  assert.equal(triagePath("calls", { rootDir: d }).exit_code, 2);
  fs.unlinkSync(path.join(sub, "big.json"));
  fs.symlinkSync(path.join(sub, "a.json"), path.join(sub, "s.json"));
  assert.equal(triagePath("calls", { rootDir: d }).exit_code, 2);
});

test("directory file count cap", () => {
  const d = tmp();
  for (let i = 0; i < 201; i++) put(d, "f" + String(i).padStart(3, "0") + ".json", J({ transcript: "follow up" }));
  const r = triagePath(".", { rootDir: d });
  assert.equal(r.exit_code, 2);
});

test("mode 000 file fails closed for non root", { skip: typeof process.getuid === "function" && process.getuid() === 0 }, () => {
  const d = tmp();
  const p = put(d, "locked.json", J({ transcript: "follow up" }));
  fs.chmodSync(p, 0o000);
  const r = triagePath("locked.json", { rootDir: d });
  fs.chmodSync(p, 0o644);
  assert.equal(r.exit_code, 2);
});

test("inline document API fails closed on null and pollution", () => {
  assert.equal(triageDocument(null).exit_code, 2);
  assert.equal(triageDocument({ transcript: "follow up" }).decision, "ROUTE_ROUTINE");
  const polluted = JSON.parse("{\"transcript\":\"follow up\",\"__proto__\":{\"a\":1}}");
  assert.equal(triageDocument(polluted).exit_code, 2);
  assert.equal(triageDocument("{\"transcript\":\"I have chest pain\"}").decision, "ESCALATE_911");
});

test("list rules exposes red flags", () => {
  const r = listRedFlagRules();
  assert.ok(r.red_flag_rules.some((x) => x.rule === "chest_pain"));
  assert.equal(r.retention_policy, "none");
});

test("CLI exit codes and output", () => {
  const d = tmp();
  put(d, "ok.json", fs.readFileSync(path.join(ROOT, "fixtures", "routine_follow_up.json")));
  put(d, "em.json", fs.readFileSync(path.join(ROOT, "fixtures", "emergency_chest_pain.json")));
  fs.copyFileSync(path.join(ROOT, "fixtures", "negation_ambiguity.jsonl"), path.join(d, "amb.jsonl"));
  let r = cli(["ok.json", "--json"], d);
  assert.equal(r.status, 0);
  assert.equal(JSON.parse(r.stdout).decision, "ROUTE_ROUTINE");
  r = cli(["em.json"], d);
  assert.equal(r.status, 2);
  assert.match(r.stdout, /ESCALATE_911/);
  r = cli(["amb.jsonl", "--json"], d);
  assert.equal(r.status, 2);
  assert.equal(JSON.parse(r.stdout).decision, "ESCALATE_911");
  r = cli(["--list-rules"], d);
  assert.equal(r.status, 0);
  r = cli(["--bogus"], d);
  assert.equal(r.status, 1);
  r = cli([], d);
  assert.equal(r.status, 1);
  r = cli(["missing.json", "--json"], d);
  assert.equal(r.status, 2);
  assert.equal(JSON.parse(r.stdout).decision, "ESCALATE_NURSE_NOW");
});

test("MCP stdio server tools and fail closed behavior", () => {
  const d = tmp();
  put(d, "ok.json", J({ transcript: "follow up" }));
  const res = mcp([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "triage_overflow_call", arguments: { path: "ok.json" } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "triage_overflow_call", arguments: { document: { transcript: "maybe not chest pain, follow up" } } } },
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "triage_overflow_call", arguments: { document: null } } },
    { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "triage_overflow_call", arguments: { path: "../ok.json" } } },
    { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "list_red_flag_rules", arguments: {} } },
    { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "triage_overflow_call", arguments: { path: "ok.json", document: {} } } },
    "not json",
    { jsonrpc: "2.0", id: 9, method: "nope" },
  ], d);
  const lines = res.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines.length, 10);
  assert.equal(lines[0].result.serverInfo.name, "corti-overflow-triage");
  const names = lines[1].result.tools.map((t) => t.name).sort();
  assert.deepEqual(names, ["list_red_flag_rules", "triage_overflow_call"]);
  assert.equal(lines[2].result.structuredContent.decision, "ROUTE_ROUTINE");
  assert.equal(lines[3].result.structuredContent.decision, "ESCALATE_911");
  assert.equal(lines[3].result.isError, true);
  assert.equal(lines[4].result.structuredContent.exit_code, 2);
  assert.equal(lines[5].result.structuredContent.exit_code, 2);
  assert.ok(lines[6].result.structuredContent.red_flag_rules.length > 0);
  assert.equal(lines[7].result.structuredContent.exit_code, 2);
  assert.equal(lines[8].error.code, -32700);
  assert.equal(lines[9].error.code, -32601);
});

test("MCP handler rejects bad requests", () => {
  assert.equal(handleMcpRequest("[]").error.code, -32600);
  assert.equal(handleMcpRequest("{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"ping\"}").error.code, -32600);
  assert.equal(handleMcpRequest(J({ jsonrpc: "2.0", id: 1, method: "tools/call", params: null })).error.code, -32602);
  const unknown = handleMcpRequest(J({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "triage_overflow_call", arguments: { document: { transcript: "follow up" }, extra: 1 } } }));
  assert.equal(unknown.result.structuredContent.exit_code, 2);
});

test("demo is static and safe", () => {
  const html = fs.readFileSync(path.join(ROOT, "demo", "index.html"), "utf8");
  for (const bad of ["innerHTML", "outerHTML", "eval(", "new Function", "fetch(", "XMLHttpRequest", "WebSocket", "<script src", "<link ", "@import", "document.write"]) {
    assert.equal(html.includes(bad), false, bad);
  }
  assert.match(html, /Emergency red flag/);
  assert.match(html, /Negation ambiguity/);
  assert.match(html, /Routine follow up/);
});

test("tracked public files have no personal cell and no dollar sign", () => {
  const files = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if ([".git", "_work", "proof", "node_modules"].includes(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else files.push(full);
    }
  };
  walk(ROOT);
  const cell = ["305", "680", "7304"].join("-");
  for (const f of files) {
    const text = fs.readFileSync(f, "utf8");
    assert.equal(text.includes(cell), false, f);
    assert.equal(text.includes(String.fromCharCode(36)), false, f);
  }
});
