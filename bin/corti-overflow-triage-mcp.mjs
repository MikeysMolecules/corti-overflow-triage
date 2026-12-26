#!/usr/bin/env node
import { handleMcpRequest } from "../src/mcp.mjs";
import { clean, MAX_MCP_LINE_BYTES } from "../src/triage.mjs";

process.stdout.on("error", (err) => {
  if (err && err.code === "EPIPE") process.exitCode = 0;
});

const rootDir = process.env.CORTI_TRIAGE_ROOT || process.cwd();
let buffer = "";
let overflow = false;

function send(obj) {
  if (!obj) return;
  process.stdout.write(cleanJsonLine(JSON.stringify(obj)) + "\n");
}

// Keep JSON structure intact while escaping raw control characters that clean() would rewrite.
function cleanJsonLine(text) {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) continue;
    out += text[i];
  }
  return out;
}

function processLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return;
  let resp;
  try {
    resp = handleMcpRequest(trimmed, { rootDir });
  } catch {
    resp = { jsonrpc: "2.0", id: null, error: { code: -32603, message: "Internal error" } };
  }
  send(resp);
}

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  buffer += chunk;
  if (Buffer.byteLength(buffer, "utf8") > MAX_MCP_LINE_BYTES + 4096 && !buffer.includes("\n")) {
    buffer = "";
    overflow = true;
    send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Request exceeds 2 MB limit" } });
    return;
  }
  let idx;
  while ((idx = buffer.indexOf("\n")) !== -1) {
    const line = buffer.slice(0, idx);
    buffer = buffer.slice(idx + 1);
    if (overflow) { overflow = false; continue; }
    processLine(line);
  }
});

process.stdin.on("end", () => {
  if (buffer.trim() && !overflow) {
    const rem = buffer;
    buffer = "";
    processLine(rem);
  }
});
void clean;
