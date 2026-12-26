import { triagePath, triageDocument, listRedFlagRules, sanitizeJson, clean, VERSION, TOOL, MAX_MCP_LINE_BYTES } from "./triage.mjs";

export const MCP_PROTOCOL_VERSION = "2024-11-05";

export const TOOLS = [
  {
    name: "triage_overflow_call",
    description: "Fail closed triage of an inbound clinic overflow call. Give either path (a local JSON, JSONL, or directory within the working root) or document (an inline transcript, Corti streams event, turn log, or FHIR R4 Bundle). Returns ROUTE_ROUTINE with a de-identified pre visit FHIR R4 intake packet that requires staff confirmation, or ESCALATE_911 / ESCALATE_NURSE_NOW with a live escalation brief. Malformed, ambiguous, or low confidence input escalates.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Local JSON, JSONL, or directory path within the working root." },
        document: { description: "Inline JSON document as an object, array, or JSON text." },
        jsonl: { type: "boolean", description: "Treat inline text as JSONL." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "list_red_flag_rules",
    description: "List the deterministic red flag rules, urgent nurse rules, negation policy, slot types, and validation rules.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

function rpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id === undefined ? null : id, error: { code, message: clean(message) } };
}

function toolResult(id, payload) {
  const safe = sanitizeJson(payload);
  return {
    jsonrpc: "2.0",
    id,
    result: {
      content: [{ type: "text", text: JSON.stringify(safe) }],
      structuredContent: safe,
      isError: safe && safe.exit_code === 2,
    },
  };
}

function failClosedPayload(message) {
  return {
    tool: TOOL,
    version: VERSION,
    decision: "ESCALATE_NURSE_NOW",
    exit_code: 2,
    retention_policy: "none",
    auto_booking_allowed: false,
    escalation_brief: {
      decision: "ESCALATE_NURSE_NOW",
      action: "Transfer to a nurse now for live triage. Do not book automatically.",
      reasons: [message],
      auto_booking_allowed: false,
      requiresClinicianReview: true,
    },
  };
}

function validId(id) {
  return id === null || typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
}

export function handleMcpRequest(line, options = {}) {
  if (typeof line !== "string") return rpcError(null, -32600, "Invalid Request");
  if (Buffer.byteLength(line, "utf8") > MAX_MCP_LINE_BYTES) return rpcError(null, -32600, "Request exceeds 2 MB limit");
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    return rpcError(null, -32700, "Parse error");
  }
  if (req === null || typeof req !== "object" || Array.isArray(req)) return rpcError(null, -32600, "Invalid Request");
  for (const key of Object.getOwnPropertyNames(req)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") return rpcError(null, -32600, "Invalid Request");
  }
  const hasId = Object.prototype.hasOwnProperty.call(req, "id");
  const id = hasId ? req.id : undefined;
  if (hasId && !validId(id)) return rpcError(null, -32600, "Invalid Request");
  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") return rpcError(hasId ? id : null, -32600, "Invalid Request");
  if (!hasId) return null; // notification
  const method = req.method;
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: TOOL, version: VERSION },
      },
    };
  }
  if (method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
  if (method === "tools/call") {
    const params = req.params;
    if (params === null || typeof params !== "object" || Array.isArray(params)) return rpcError(id, -32602, "Invalid params");
    const name = params.name;
    const args = params.arguments === undefined ? {} : params.arguments;
    if (args === null || typeof args !== "object" || Array.isArray(args)) return toolResult(id, failClosedPayload("tool arguments must be an object"));
    for (const key of Object.getOwnPropertyNames(args)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") return toolResult(id, failClosedPayload("tool arguments contain a forbidden key"));
    }
    if (name === "list_red_flag_rules") return toolResult(id, { ...listRedFlagRules(), exit_code: 0 });
    if (name !== "triage_overflow_call") return rpcError(id, -32602, "Unknown tool");
    const allowed = new Set(["path", "document", "jsonl"]);
    for (const key of Object.keys(args)) {
      if (!allowed.has(key)) return toolResult(id, failClosedPayload("unknown tool argument"));
    }
    const hasPath = Object.prototype.hasOwnProperty.call(args, "path");
    const hasDoc = Object.prototype.hasOwnProperty.call(args, "document");
    if (hasPath === hasDoc) return toolResult(id, failClosedPayload("give exactly one of path or document"));
    if (Object.prototype.hasOwnProperty.call(args, "jsonl") && typeof args.jsonl !== "boolean") {
      return toolResult(id, failClosedPayload("jsonl must be a boolean"));
    }
    try {
      if (hasPath) {
        if (typeof args.path !== "string") return toolResult(id, failClosedPayload("path must be a string"));
        return toolResult(id, triagePath(args.path, { rootDir: options.rootDir }));
      }
      return toolResult(id, triageDocument(args.document, { jsonl: args.jsonl === true }));
    } catch {
      return toolResult(id, failClosedPayload("triage failed closed"));
    }
  }
  return rpcError(id, -32601, "Method not found");
}
