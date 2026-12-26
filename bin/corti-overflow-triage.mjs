#!/usr/bin/env node
import { triagePath, formatHuman, clean, redactText, redactFileLabel, sanitizeJson, listRedFlagRules, VERSION, TOOL } from "../src/triage.mjs";

function usage() {
  return [
    TOOL + " " + VERSION,
    "Usage: corti-overflow-triage <path> [--json] [--list-rules]",
    "",
    "Offline fail closed triage for inbound clinic overflow call transcripts and Corti streaming turn logs.",
    "Reads local JSON, JSONL, or a directory of them. Never calls Corti and never books an appointment.",
    "Requests are evaluated with the X-Corti-Retention-Policy: none default.",
    "",
    "Exit codes: 0 ROUTE_ROUTINE, 2 escalation or fail closed block, 1 usage error.",
    "",
  ].join("\n");
}

function onPipeError(err) {
  if (err && err.code === "EPIPE") return;
  process.exitCode = 1;
}
process.stdout.on("error", onPipeError);
process.stderr.on("error", onPipeError);

const args = process.argv.slice(2);
let json = false;
let target = null;
let stop = false;
let afterDash = false;

// Usage errors can echo an argument that holds PHI, including digits glued to letters.
function redactUsage(message) {
  const base = redactText(message).replace(/\d{7,}/g, "[REDACTED_PHONE]");
  const marker = "unknown option ";
  const at = base.indexOf(marker);
  if (at === -1) return base;
  return base.slice(0, at + marker.length) + redactFileLabel(base.slice(at + marker.length));
}

function failUsage(message) {
  process.exitCode = 1;
  if (json || args.includes("--json")) {
    process.stdout.write(JSON.stringify(sanitizeJson({ tool: TOOL, version: VERSION, error: clean(redactUsage(message)), exit_code: 1, decision: "USAGE_ERROR" })) + "\n");
  } else {
    process.stderr.write(clean(redactUsage(TOOL + ": " + message)) + "\n");
  }
  stop = true;
}

for (let i = 0; i < args.length && !stop; i++) {
  const arg = args[i];
  if (!afterDash && arg === "--") { afterDash = true; continue; }
  if (!afterDash && arg === "--json") { json = true; continue; }
  if (!afterDash && (arg === "--help" || arg === "-h")) {
    process.exitCode = 0;
    process.stdout.write(usage());
    stop = true;
    continue;
  }
  if (!afterDash && (arg === "--version" || arg === "-v")) {
    process.exitCode = 0;
    process.stdout.write(VERSION + "\n");
    stop = true;
    continue;
  }
  if (!afterDash && arg === "--list-rules") {
    process.exitCode = 0;
    const rules = listRedFlagRules();
    if (json) process.stdout.write(JSON.stringify(rules, null, 2) + "\n");
    else for (const r of rules.rules) process.stdout.write(r.id + "  " + r.title + "\n");
    stop = true;
    continue;
  }
  if (!afterDash && arg.startsWith("-")) {
    failUsage("unknown option " + arg);
    continue;
  }
  if (target === null) target = arg;
  else failUsage("only one path is accepted");
}

if (!stop && target === null) failUsage("a file or directory path is required");

if (!stop) {
  let report;
  try {
    report = triagePath(target);
  } catch {
    process.exitCode = 2;
    const fallback = { tool: TOOL, version: VERSION, decision: "ESCALATE_NURSE_NOW", exit_code: 2, input_error: "triage failed closed" };
    process.stdout.write(json ? JSON.stringify(fallback) + "\n" : formatHuman({ ...fallback, calls: [], findings: [], calls_scanned: 0, files_scanned: 0, finding_count: 0, escalation_brief: { action: "Transfer to a nurse now for live triage. Do not book automatically.", reasons: ["triage failed closed"] } }));
    report = null;
  }
  if (report) {
    process.exitCode = report.exit_code;
    if (json) process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    else process.stdout.write(formatHuman(report));
  }
}
