import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

export const VERSION = "0.1.0";
export const TOOL = "corti-overflow-triage";
export const RETENTION_HEADER = "X-Corti-Retention-Policy";
export const RETENTION_POLICY = "none";

export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_DIR_FILE_BYTES = 512 * 1024;
export const MAX_FILES = 200;
export const MAX_DIR_DEPTH = 16;
export const MAX_JSON_DEPTH = 64;
export const MAX_STRING = 20000;
export const MAX_CALLS = 1000;
export const MAX_SEGMENTS = 5000;
export const MAX_MCP_LINE_BYTES = 2 * 1024 * 1024;
export const LOW_CONFIDENCE = 0.8;

const END = String.fromCharCode(36);
const POLLUTION_KEYS = new Set(["__proto__", "prototype", "constructor"]);
const SCAN_EXT = new Set([".json", ".jsonl", ".ndjson"]);
const SKIP_NAMES = new Set([".DS_Store"]);

export const DECISIONS = Object.freeze({
  ROUTINE: "ROUTE_ROUTINE",
  NURSE: "ESCALATE_NURSE_NOW",
  EMERGENCY: "ESCALATE_911",
});

export const SLOT_TYPES = Object.freeze([
  "same_day_sick",
  "medication_refill",
  "follow_up",
  "preventive_wellness",
  "lab_review",
]);

export const RULES = Object.freeze({
  COT001: { severity: "fail_closed", title: "Input is malformed, incomplete, corrupt, or unsafe to read" },
  COT002: { severity: "escalate", title: "Emergency red flag symptom is present" },
  COT003: { severity: "escalate", title: "Negation around a red flag is ambiguous, hedged, or partial" },
  COT004: { severity: "escalate", title: "Red flag appears in low confidence speech recognition text" },
  COT005: { severity: "escalate", title: "Urgent symptom needs a nurse review before booking" },
  COT006: { severity: "fail_closed", title: "Overall speech recognition confidence is below the routine threshold" },
  COT007: { severity: "fail_closed", title: "Prototype pollution key is present" },
  COT008: { severity: "fail_closed", title: "Duplicate JSON key hides an earlier value" },
  COT009: { severity: "fail_closed", title: "Input exceeds a size, count, or depth cap" },
  COT010: { severity: "fail_closed", title: "Wrapper or container structure is ambiguous" },
  COT011: { severity: "fail_closed", title: "Date or timestamp is not a real calendar value" },
  COT012: { severity: "fail_closed", title: "Control, delete, or bidirectional character is present" },
  COT013: { severity: "fail_closed", title: "Retention policy is not none" },
  COT014: { severity: "fail_closed", title: "Field has the wrong type or an undocumented value" },
  COT015: { severity: "fail_closed", title: "Secret shaped value is present" },
  COT016: { severity: "fail_closed", title: "Transcript is incomplete or has no final text" },
  COT017: { severity: "info", title: "Routine call routed with a staff confirmed intake packet" },
});

// ---------------------------------------------------------------------------
// Text hygiene and redaction
// ---------------------------------------------------------------------------

function isUnsafeCode(c) {
  if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return true;
  if (c === 0x061c || (c >= 0x200b && c <= 0x200f)) return true;
  if (c === 0x2028 || c === 0x2029 || (c >= 0x202a && c <= 0x202e)) return true;
  if (c >= 0x2060 && c <= 0x2069 || c === 0xfeff) return true;
  return false;
}

export function clean(value) {
  const text = String(value ?? "");
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x1b) {
      const next = text.charCodeAt(i + 1);
      if (next === 0x5b) {
        i += 2;
        while (i < text.length) {
          const n = text.charCodeAt(i);
          if (n >= 0x40 && n <= 0x7e) break;
          i++;
        }
        continue;
      }
      i++;
      continue;
    }
    if (isUnsafeCode(c)) {
      out += "\\u" + c.toString(16).padStart(4, "0");
      continue;
    }
    out += text[i];
  }
  return out;
}

const SECRET_PATTERNS = [
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
  /\bBearer\s+[A-Za-z0-9._~+\/\-]{8,}=*/gi,
  /\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxai-[A-Za-z0-9]{20,}\b/g,
  /\b(?:client_secret|access_token|refresh_token|api[_\-]?key|password|authorization)\b["']?\s*[:=]\s*["']?[^\s"',}&]+/gi,
];

const PHI_PATTERNS = [
  [/\b\d{3}-\d{2}-\d{4}\b/g, "[REDACTED_SSN]"],
  [/\b(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}\b/g, "[REDACTED_PHONE]"],
  [/\b\d{10}\b/g, "[REDACTED_PHONE]"],
  [/[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/g, "[REDACTED_EMAIL]"],
  [/\b(?:mrn|medical record(?: number)?|record number|member id|policy number)\s*[:#]?\s*[A-Za-z0-9\-]{3,}/gi, "[REDACTED_ID]"],
  [/\b(?:date of birth|dob|born on|birthday)\s*[:#]?\s*[A-Za-z0-9,\/\.\- ]{4,20}?\d{2,4}\b/gi, "[REDACTED_DOB]"],
  [/\b\d{1,2}\/\d{1,2}\/\d{2,4}\b/g, "[REDACTED_DATE]"],
  [/\b\d{1,5}\s+[A-Za-z0-9.\s]{2,40}\s(?:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|court|ct|way)\b\.?/gi, "[REDACTED_ADDRESS]"],
  [/\b(?:my name is|this is|name is|speaking with|i am|i'm)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?/g, "[REDACTED_NAME]"],
];

export function redactFileLabel(value) {
  let out = String(value ?? "").replace(/_/g, " ");
  out = redactText(out);
  // File labels can hold lowercase, camel case, comma separated, or accented names.
  // Redact every letter run except a trailing json, jsonl, or ndjson extension.
  const extMatch = out.match(new RegExp("\\.(?:json|jsonl|ndjson)" + END, "i"));
  const ext = extMatch ? extMatch[0] : "";
  let stem = ext ? out.slice(0, out.length - ext.length) : out;
  stem = stem.replace(/\p{L}[\p{L}\p{M}]*/gu, "[REDACTED_NAME]");
  return stem + ext;
}

export function redactText(value) {
  let out = String(value ?? "");
  for (const re of SECRET_PATTERNS) out = out.replace(re, "[REDACTED_SECRET]");
  for (const [re, label] of PHI_PATTERNS) out = out.replace(re, label);
  return clean(out);
}

const IDENTIFIER_KEYS = new Set([
  "name", "patientname", "firstname", "lastname", "fullname", "given", "family", "phone", "phonenumber",
  "telecom", "email", "address", "birthdate", "dob", "ssn", "mrn", "identifier", "callername", "caller",
  "callback", "callbacknumber", "contact",
]);
const SECRET_KEYS = new Set([
  "clientsecret", "accesstoken", "refreshtoken", "authorization", "apikey", "password", "token", "secret", "cookie",
]);

function normKey(key) {
  return String(key || "").toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function sanitizeJson(value, depth = 0, keyName = "") {
  if (depth > MAX_JSON_DEPTH + 4) return null;
  const nk = normKey(keyName);
  if (typeof value === "string") {
    if (IDENTIFIER_KEYS.has(nk)) return "[REDACTED_PHI]";
    if (SECRET_KEYS.has(nk)) return "[REDACTED_SECRET]";
    return redactText(value);
  }
  if (typeof value === "number" && (IDENTIFIER_KEYS.has(nk) || SECRET_KEYS.has(nk))) return "[REDACTED]";
  if (Array.isArray(value)) return value.map((item) => sanitizeJson(item, depth + 1, keyName));
  if (value !== null && typeof value === "object") {
    const out = Object.create(null);
    for (const key of Object.keys(value)) {
      Object.defineProperty(out, clean(key), {
        value: sanitizeJson(value[key], depth + 1, key),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

// ---------------------------------------------------------------------------
// JSON parsing with a distinct failure sentinel
// ---------------------------------------------------------------------------

const PARSE_FAILED = Symbol("parse failed");

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasOwn(obj, key) {
  return isObject(obj) && Object.prototype.hasOwnProperty.call(obj, key);
}

function toNullProto(value, depth) {
  if (depth > MAX_JSON_DEPTH + 2 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    const out = [];
    for (let i = 0; i < value.length; i++) out.push(toNullProto(value[i], depth + 1));
    return out;
  }
  const out = Object.create(null);
  for (const key of Object.keys(value)) {
    Object.defineProperty(out, key, {
      value: toNullProto(value[key], depth + 1),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function nestingTooDeep(text) {
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inStr) {
      if (esc) esc = false;
      else if (c === 92) esc = true;
      else if (c === 34) inStr = false;
      continue;
    }
    if (c === 34) inStr = true;
    else if (c === 123 || c === 91) {
      depth++;
      if (depth > MAX_JSON_DEPTH) return true;
    } else if (c === 125 || c === 93) {
      if (depth > 0) depth--;
    }
  }
  return false;
}

function decodeJsonString(raw) {
  try {
    return JSON.parse('"' + raw + '"');
  } catch {
    return raw;
  }
}

function hasDuplicateKeys(text) {
  const stack = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c === 34) {
      let j = i + 1;
      let esc = false;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (esc) esc = false;
        else if (d === 92) esc = true;
        else if (d === 34) break;
        j++;
      }
      const raw = text.slice(i + 1, j);
      let k = j + 1;
      while (k < n && (text.charCodeAt(k) === 32 || text.charCodeAt(k) === 9 || text.charCodeAt(k) === 10 || text.charCodeAt(k) === 13)) k++;
      if (text.charCodeAt(k) === 58 && stack.length && stack[stack.length - 1].kind === "object") {
        const key = decodeJsonString(raw);
        const keys = stack[stack.length - 1].keys;
        if (keys.has(key)) return true;
        keys.add(key);
      }
      i = j + 1;
      continue;
    }
    if (c === 123) stack.push({ kind: "object", keys: new Set() });
    else if (c === 91) stack.push({ kind: "array" });
    else if (c === 125 || c === 93) stack.pop();
    i++;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

class Findings {
  constructor() {
    this.list = [];
  }
  add(id, file, line, message, extra) {
    const rule = RULES[id] || { severity: "fail_closed" };
    const item = {
      id,
      severity: rule.severity,
      file: redactFileLabel(file),
      line: Number.isInteger(line) ? line : 1,
      message: clean(message),
    };
    if (extra && typeof extra === "object") {
      for (const k of Object.keys(extra)) item[k] = extra[k];
    }
    if (this.list.length < 500) this.list.push(item);
  }
  has(id) {
    return this.list.some((f) => f.id === id);
  }
}

// ---------------------------------------------------------------------------
// Structural validation: pollution, duplicates already checked, strings, chars, dates
// ---------------------------------------------------------------------------

const DATE_KEY_RE = new RegExp("(?:At|Date|Time|Timestamp|_at|_date|timestamp|date|startedAt|endedAt)" + END);
const ISO_RE = new RegExp("^(\\d{4})-(\\d{2})-(\\d{2})(?:[T ](\\d{2}):(\\d{2})(?::(\\d{2})(?:\\.\\d{1,9})?)?(Z|[+\\-]\\d{2}:\\d{2})?)?" + END);

function daysInMonth(y, m) {
  if (m === 2) return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0 ? 29 : 28;
  return [4, 6, 9, 11].includes(m) ? 30 : 31;
}

export function isRealIsoDate(value) {
  if (typeof value !== "string") return false;
  const m = ISO_RE.exec(value);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (mo < 1 || mo > 12) return false;
  if (d < 1 || d > daysInMonth(y, mo)) return false;
  if (m[4] !== undefined) {
    const hh = Number(m[4]);
    const mm = Number(m[5]);
    const ss = m[6] === undefined ? 0 : Number(m[6]);
    if (hh > 23 || mm > 59 || ss > 60) return false;
    if (m[7] && m[7] !== "Z") {
      const oh = Number(m[7].slice(1, 3));
      const om = Number(m[7].slice(4, 6));
      if (oh > 14 || om > 59) return false;
    }
  }
  return true;
}

function checkStringChars(value, file, line, findings, allowWhitespace) {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (allowWhitespace && (c === 0x09 || c === 0x0a || c === 0x0d)) continue;
    if (isUnsafeCode(c)) return true;
  }
  return false;
}

const FREE_TEXT_KEYS = new Set(["transcript", "text", "body", "div", "note", "display", "title", "description"]);

function walkStructure(value, file, line, findings, depth, keyName) {
  if (depth > MAX_JSON_DEPTH + 2) {
    findings.add("COT009", file, line, "JSON nesting is deeper than " + MAX_JSON_DEPTH);
    return;
  }
  if (typeof value === "string") {
    if (value.length > MAX_STRING) {
      findings.add("COT009", file, line, "string exceeds " + MAX_STRING + " characters");
      return;
    }
    const free = FREE_TEXT_KEYS.has(String(keyName || ""));
    if (checkStringChars(value, file, line, findings, free)) {
      findings.add("COT012", file, line, "string contains a control, delete, or bidirectional character");
    }
    if (DATE_KEY_RE.test(String(keyName || "")) && !FREE_TEXT_KEYS.has(String(keyName || ""))) {
      if (!isRealIsoDate(value)) findings.add("COT011", file, line, "date field is not a real ISO 8601 calendar value");
    }
    for (const re of SECRET_PATTERNS) {
      re.lastIndex = 0;
      if (re.test(value)) {
        findings.add("COT015", file, line, "secret shaped value is present");
        break;
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) walkStructure(item, file, line, findings, depth + 1, keyName);
    return;
  }
  if (!isObject(value)) return;
  for (const key of Object.keys(value)) {
    if (POLLUTION_KEYS.has(key)) findings.add("COT007", file, line, "object key " + key + " is not allowed");
    if (checkStringChars(key, file, line, findings, false)) {
      findings.add("COT012", file, line, "object key contains a control, delete, or bidirectional character");
    }
    if (key.length > 256) findings.add("COT009", file, line, "object key exceeds 256 characters");
    walkStructure(value[key], file, line, findings, depth + 1, key);
  }
}

// ---------------------------------------------------------------------------
// Clinical rules
// ---------------------------------------------------------------------------

// Each phrase is matched on normalized lowercase text with single spaces.
const RED_FLAGS = [
  { id: "chest_pain", level: "911", phrases: ["chest pain", "chest pains", "chest pressure", "chest tightness", "pain in my chest", "pain in the chest", "chest hurts", "chest is hurting", "crushing chest", "pressure in my chest", "pressure in the chest", "pressure in his chest", "pressure in her chest", "pressure on my chest", "chest is tight", "chest feels tight", "tight chest", "tightness in my chest", "tightness in the chest", "chest is heavy", "heaviness in my chest"] },
  { id: "breathing", level: "911", phrases: ["shortness of breath", "short of breath", "cannot breathe", "can not breathe", "cant breathe", "difficulty breathing", "trouble breathing", "hard to breathe", "struggling to breathe", "gasping", "not breathing", "stopped breathing", "turning blue", "lips are blue", "blue lips", "choking", "catch my breath", "catching my breath", "catch his breath", "catch her breath", "catch their breath", "lips turned blue", "lips are turning blue", "turned blue", "turning grey", "turning gray"] },
  { id: "stroke", level: "911", phrases: ["stroke", "face drooping", "face is drooping", "facial droop", "drooping face", "slurred speech", "speech is slurred", "slurring words", "one side of my face", "arm weakness", "weakness on one side", "numb on one side", "sudden numbness", "cannot speak", "cant speak", "numb on the left", "numb on the right", "face is numb", "face numb"] },
  { id: "severe_bleeding", level: "911", phrases: ["severe bleeding", "bleeding heavily", "heavy bleeding", "bleeding a lot", "will not stop bleeding", "wont stop bleeding", "cannot stop the bleeding", "cant stop the bleeding", "vomiting blood", "throwing up blood", "coughing up blood", "blood in vomit", "hemorrhage", "hemorrhaging", "coughing blood", "coughing up red blood", "throwing up red blood", "bleeding and it will not stop", "bleeding that will not stop", "bleeding will not stop", "will not stop bleeding", "bleeding does not stop", "bleeding that does not stop", "bleeding wont stop", "wont stop bleeding", "blood is pouring", "pouring blood", "blood pouring"] },
  { id: "suicidal_ideation", level: "911", phrases: ["suicidal", "suicide", "kill myself", "killing myself", "end my life", "ending my life", "want to die", "wanna die", "better off dead", "hurt myself", "harm myself", "not want to live", "do not want to live", "dont want to live", "end it all", "ending it all", "do not want to be alive", "dont want to be alive", "not want to be alive", "no reason to live", "do not want to be here anymore", "want to be dead"] },
  { id: "anaphylaxis", level: "911", phrases: ["anaphylaxis", "anaphylactic", "throat is closing", "throat closing", "throat is swelling", "throat swelling", "tongue is swelling", "tongue swelling", "lips are swelling", "severe allergic reaction", "throat feels like it is closing", "throat is closing up", "throat closing up", "throat feels like it is closing up", "throat is closing up"] },
  { id: "altered_mental_status", level: "911", phrases: ["altered mental status", "unresponsive", "unconscious", "passed out", "passing out", "not waking up", "will not wake up", "wont wake up", "confused and", "suddenly confused", "seizure", "seizures", "convulsion", "convulsions", "overdose", "overdosed", "fainted", "fainting", "took all my pills", "took all of my pills", "took all his pills", "took all her pills", "took all the pills", "swallowed all my pills", "took a whole bottle of pills", "took the whole bottle"] },
  { id: "cardiac_arrest", level: "911", phrases: ["heart attack", "cardiac arrest", "no pulse", "collapsed"] },
  { id: "worst_headache", level: "911", phrases: ["worst headache of my life", "sudden severe headache", "thunderclap headache"] },
  { id: "pregnancy_emergency", level: "911", phrases: ["pregnant and bleeding", "bleeding while pregnant"] },
];

const URGENT_FLAGS = [
  { id: "high_fever", level: "nurse", phrases: ["high fever", "fever of 104", "fever of 105", "fever over 103"] },
  { id: "severe_pain", level: "nurse", phrases: ["severe pain", "worst pain", "unbearable pain", "severe abdominal pain", "severe stomach pain", "severe headache"] },
  { id: "infant_concern", level: "nurse", phrases: ["newborn fever", "baby is not feeding", "infant fever", "baby wont wake", "baby will not wake"] },
  { id: "dehydration", level: "nurse", phrases: ["cannot keep fluids down", "cant keep fluids down", "signs of dehydration", "severely dehydrated"] },
  { id: "mental_health_concern", level: "nurse", phrases: ["self harm", "hearing voices", "panic attack"] },
];

const NEGATION_CLEAR = [
  "no", "not", "denies", "denied", "deny", "denying", "without", "negative for", "ruled out", "never had", "free of",
];

const HEDGE_CUES = [
  "maybe", "may be", "perhaps", "possibly", "possible", "might", "not sure", "unsure", "uncertain", "unclear",
  "i think", "i guess", "i believe", "could be", "kind of", "sort of", "kinda", "sorta", "probably", "not really",
  "hard to say", "hard to tell", "cannot tell", "cant tell", "can not tell", "do not know", "dont know", "don't know",
  "or not", "a little", "slight", "slightly", "some", "sometimes", "occasional", "occasionally", "questionable",
  "not certain", "whether", "if", "almost", "barely",
];

const SLOT_RULES = [
  { slot: "medication_refill", phrases: ["refill", "prescription", "renew my medication", "out of my medication", "ran out of", "pharmacy"] },
  { slot: "lab_review", phrases: ["lab results", "labs", "blood work", "bloodwork", "test results", "results of my", "lab review"] },
  { slot: "preventive_wellness", phrases: ["physical", "wellness", "annual exam", "annual check", "checkup", "check up", "screening", "vaccination", "vaccine", "immunization", "flu shot"] },
  { slot: "follow_up", phrases: ["follow up", "followup", "follow-up", "recheck", "check in after", "after my surgery", "post op", "postop"] },
  { slot: "same_day_sick", phrases: ["fever", "cough", "sore throat", "cold", "flu", "sick", "earache", "ear pain", "rash", "congestion", "runny nose", "vomiting", "diarrhea", "stomach bug", "sinus", "uti", "urinary", "pink eye", "headache", "sprain", "today"] },
];

// Common confusable letters from Cyrillic, Greek, and other scripts mapped to Latin.
const CONFUSABLES = new Map(Object.entries({
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
  "\u0458": "j", "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u0455": "s", "\u04cf": "l", "\u0261": "g",
  "\u03b1": "a", "\u03bf": "o", "\u03bd": "v", "\u03c1": "p", "\u03c4": "t", "\u03ba": "k", "\u03b9": "i", "\u03c5": "u",
  "\u03f2": "c", "\u0392": "b", "\u0397": "h", "\u0399": "i", "\u039a": "k", "\u039c": "m", "\u039d": "n", "\u03a1": "p",
  "\u03a4": "t", "\u03a7": "x", "\u0396": "z", "\u0395": "e", "\u0391": "a", "\u039f": "o",
  "\u0410": "a", "\u0412": "b", "\u0415": "e", "\u041a": "k", "\u041c": "m", "\u041d": "h", "\u041e": "o", "\u0420": "p",
  "\u0421": "c", "\u0422": "t", "\u0423": "y", "\u0425": "x", "\u0406": "i", "\u0408": "j", "\u0405": "s",
  "\u0131": "i", "\u0142": "l", "\u00f8": "o", "\u0111": "d", "\u0127": "h", "\u0167": "t", "\u0180": "b",
  "\u0251": "a", "\u1d00": "a", "\u1d04": "c", "\u1d07": "e", "\u1d0f": "o", "\u0578": "n", "\u0585": "o",
}));

const LETTER_RE = /\p{L}/u;
const MARK_RE = /\p{M}/gu;

// NFKC folds fullwidth and compatibility forms, NFD plus mark stripping removes accents,
// and confusable folding maps look alike letters to Latin. Any letter still outside a to z
// after folding is reported so the call fails closed instead of losing a red flag.
export function foldUnicode(text) {
  let t = String(text).normalize("NFKC");
  t = t.normalize("NFD").replace(MARK_RE, "");
  let out = "";
  let unfolded = false;
  for (const ch of t) {
    const mapped = CONFUSABLES.get(ch);
    if (mapped !== undefined) {
      out += mapped;
      continue;
    }
    if (ch.charCodeAt(0) > 0x7f && LETTER_RE.test(ch)) {
      unfolded = true;
      out += " ";
      continue;
    }
    out += ch;
  }
  return { text: out, unfolded };
}

function normalizeText(text) {
  let t = foldUnicode(text).text.toLowerCase();
  t = t.replace(/[\u2018\u2019\u02bc]/g, "'");
  t = t.replace(/\bcan't\b/g, "cannot").replace(/\bwon't\b/g, "will not").replace(/\bdon't\b/g, "do not");
  t = t.replace(/\bdoesn't\b/g, "does not").replace(/\bdidn't\b/g, "did not").replace(/\bisn't\b/g, "is not");
  t = t.replace(/\bwasn't\b/g, "was not").replace(/\bhaven't\b/g, "have not").replace(/\bhasn't\b/g, "has not");
  t = t.replace(/\bi'm\b/g, "i am");
  let out = "";
  for (let i = 0; i < t.length; i++) {
    const ch = t[i];
    if (ch === "?" ) out += " ? ";
    else if (/[a-z0-9]/.test(ch)) out += ch;
    else if (ch === "'" || ch === "-") {
      // Apostrophes inside contractions were expanded above. Any remaining apostrophe,
      // and every hyphen, slash, or similar joiner, separates words: chest-pain, chest'pain.
      out += " ";
    }
    else if (ch === "." || ch === "!" || ch === ";" || ch === "," ) out += " | ";
    else out += " ";
  }
  return out.replace(/\s+/g, " ").trim();
}

function phraseRegex(phrase) {
  const escaped = phrase.replace(/[.*+?^{}()|[\]\\]/g, "\\&").replace(/ /g, "\\s+");
  return new RegExp("(^|[^a-z0-9])(" + escaped + ")(?=[^a-z0-9]|" + END + ")", "g");
}

const PHRASE_CACHE = new Map();
function compiled(phrase) {
  if (!PHRASE_CACHE.has(phrase)) PHRASE_CACHE.set(phrase, phraseRegex(phrase));
  return PHRASE_CACHE.get(phrase);
}

function findPhraseHits(norm, phrase) {
  const re = compiled(phrase);
  re.lastIndex = 0;
  const hits = [];
  let m;
  while ((m = re.exec(norm)) !== null) {
    const start = m.index + m[1].length;
    hits.push({ start, end: start + m[2].length });
    if (m[0].length === 0) re.lastIndex++;
  }
  return hits;
}

function clauseBefore(norm, start) {
  const slice = norm.slice(Math.max(0, start - 80), start);
  const cut = slice.lastIndexOf("|");
  return (cut >= 0 ? slice.slice(cut + 1) : slice).trim();
}

function clauseAfter(norm, end) {
  const slice = norm.slice(end, end + 60);
  const cut = slice.indexOf("|");
  return (cut >= 0 ? slice.slice(0, cut) : slice).trim();
}

function containsCue(clause, cues) {
  const padded = " " + clause.replace(/\|/g, " ") + " ";
  for (const cue of cues) {
    if (padded.includes(" " + cue + " ")) return cue;
  }
  return null;
}


const NEGATION_WORDS = new Set([
  "no", "not", "denies", "denied", "deny", "denying", "without", "negative", "never", "ruled", "free",
]);

// A negation cue is trustworthy only when its original token was plain ASCII.
// Accent stripping or homoglyph folding can turn "ño", "nö", "nó", or "ñot" into "no" or "not".
function hasSuspiciousNegation(original) {
  const tokens = String(original).match(/[\p{L}\p{M}\p{Cf}\p{N}]+/gu) || [];
  for (const tok of tokens) {
    if (!/[^\x00-\x7F]/.test(tok)) continue;
    const folded = foldUnicode(tok).text.toLowerCase().replace(/[^a-z]+/g, " ").trim();
    if (!folded) continue;
    for (const word of folded.split(" ")) {
      if (NEGATION_WORDS.has(word)) return true;
    }
  }
  return false;
}

function collapsePossessiveS(norm) {
  return norm.replace(/\b([a-z]{2,})\s+s\b/g, (_m, word) => word);
}

function loosenClausePunctuation(norm) {
  return norm.replace(/(\S+)\s+\|\s+/g, (m, prev) => {
    if (["no", "not", "never", "denies", "denied", "deny", "denying", "without", "negative", "ruled", "free"].includes(prev)) return prev + " | ";
    return prev + " ";
  });
}

function collapseSpacedLetters(norm) {
  return norm.replace(/\b(?:[a-z]\s+){2,}[a-z]\b/g, (m) => m.replace(/\s+/g, ""));
}

function scanVariants(norm) {
  const out = [norm];
  const possessive = collapsePossessiveS(norm);
  if (!out.includes(possessive)) out.push(possessive);
  const loosened = loosenClausePunctuation(norm);
  if (!out.includes(loosened)) out.push(loosened);
  const loosenedPossessive = collapsePossessiveS(loosened);
  if (!out.includes(loosenedPossessive)) out.push(loosenedPossessive);
  for (const base of [...out]) {
    const spaced = collapseSpacedLetters(base);
    if (!out.includes(spaced)) out.push(spaced);
  }
  return out;
}

// Classify one red flag mention: affirmed, negated, or ambiguous.
function classifyMention(norm, hit, original) {
  const before = clauseBefore(norm, hit.start);
  const after = clauseAfter(norm, hit.end);
  const beforeWords = before.split(" ").filter(Boolean);
  const window = beforeWords.slice(-6).join(" ");
  const hedgeBefore = containsCue(window, HEDGE_CUES);
  const afterWords = after.split(" ").filter(Boolean).slice(0, 4).join(" ");
  const hedgeAfter = containsCue(afterWords, HEDGE_CUES);
  const question = after.startsWith("?") || norm.slice(hit.end, hit.end + 3).includes("?");
  const negatedBefore = containsCue(window, NEGATION_CLEAR);
  const negatedAfter = /^(?:is |was |has been )?(?:denied|not present|ruled out|negative)\b/.test(afterWords) ? "post" : null;
  // Double negation or negation plus hedge is ambiguous.
  // Double negation is ambiguous only when two negation cues are stacked, as in "not no chest pain".
  // Coordinated clear negation, as in "no chest pain and no shortness of breath", stays clear.
  const doubleNegation = /\b(?:no|not|never|without)\s+(?:no|not|never)\b/.test(window);
  if (hedgeBefore || hedgeAfter || question) return "ambiguous";
  if (negatedBefore && doubleNegation) return "ambiguous";
  if (negatedBefore && /\b(?:no longer|not anymore|not any more)\b/.test(window)) return "ambiguous";
  if (negatedBefore) {
    // "not" directly before is clear only when adjacent or with a short link word.
    const tail = beforeWords.slice(-3).join(" ");
    if (new RegExp("\\b(?:no|not|denies|denied|deny|denying|without|negative for|ruled out|never had|free of)(?: (?:any|a|the|have|had|having|been|really|of|signs|sign|of any|longer))?" + END).test(tail)) {
      if (new RegExp("\\breally" + END).test(tail)) return "ambiguous";
      if (hasSuspiciousNegation(original)) return "ambiguous";
      return "negated";
    }
    return "ambiguous";
  }
  let cls;
  if (negatedAfter) cls = "negated";
  else if (/^(?:no|not)\b/.test(afterWords)) cls = "ambiguous";
  else cls = "affirmed";
  if (cls === "negated" && hasSuspiciousNegation(original)) return "ambiguous";
  return cls;
}

function findJoinedHits(norm, phrase) {
  const joined = phrase.replace(/ /g, "");
  if (joined === phrase || joined.length < 6) return [];
  return findPhraseHits(norm, joined);
}

function scanClinicalText(text, confidence, source, result) {
  const folded = foldUnicode(text);
  if (folded.unfolded) result.unfoldedLetters = true;
  const norm = normalizeText(text);
  if (!norm) return;
  const lowConf = typeof confidence === "number" && confidence < LOW_CONFIDENCE;
  for (const variant of scanVariants(norm)) {
    for (const group of [...RED_FLAGS, ...URGENT_FLAGS]) {
      for (const phrase of group.phrases) {
        for (const hit of [...findPhraseHits(variant, phrase), ...findJoinedHits(variant, phrase)]) {
          const cls = classifyMention(variant, hit, text);
          result.mentions.push({ rule: group.id, level: group.level, phrase, classification: cls, source, lowConfidence: lowConf });
        }
      }
    }
  }
  for (const slot of SLOT_RULES) {
    for (const phrase of slot.phrases) {
      if (findPhraseHits(norm, phrase).length) result.slotHits.push(slot.slot);
    }
  }
}

// ---------------------------------------------------------------------------
// Call extraction
// ---------------------------------------------------------------------------

const WRAPPER_KEYS = ["calls", "records", "items", "transcripts", "results", "logs"];
const CALL_KEYS = ["transcript", "turns", "segments", "events", "messages", "data", "text", "facts", "bundle", "resourceType", "type", "event", "payload"];
const STREAM_EVENT_TYPES = new Set(["transcript", "facts", "CONFIG_ACCEPTED", "CONFIG_DENIED", "CONFIG_TIMEOUT", "CONFIG_NOT_PROVIDED", "usage", "delta_usage", "ENDED", "flush", "flushed", "error", "end"]);
const RETENTION_KEYS = ["retentionPolicy", "retention_policy", "X-Corti-Retention-Policy", "x-corti-retention-policy"];
const CONFIDENCE_KEYS = ["confidence", "asrConfidence", "asr_confidence"];
const DATE_FIELDS = ["startedAt", "started_at", "timestamp", "recordedAt", "createdAt", "endedAt", "callTime"];

function looksLikeCall(obj) {
  if (!isObject(obj)) return false;
  return CALL_KEYS.some((k) => hasOwn(obj, k));
}

function checkRetention(obj, file, line, findings) {
  for (const key of RETENTION_KEYS) {
    if (!hasOwn(obj, key)) continue;
    const v = obj[key];
    if (typeof v !== "string" || v !== "none") {
      findings.add("COT013", file, line, "retention policy must be the string none");
    }
  }
  if (hasOwn(obj, "headers")) {
    const h = obj.headers;
    if (!isObject(h)) {
      findings.add("COT014", file, line, "headers must be an object");
    } else {
      checkRetention(h, file, line, findings);
    }
  }
}

function readConfidence(obj, file, line, findings) {
  let found = null;
  for (const key of CONFIDENCE_KEYS) {
    if (!hasOwn(obj, key)) continue;
    const v = obj[key];
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0 || v > 1) {
      findings.add("COT014", file, line, "confidence must be a number from 0 to 1");
      continue;
    }
    found = found === null ? v : Math.min(found, v);
  }
  return found;
}

function checkDates(obj, file, line, findings) {
  for (const key of DATE_FIELDS) {
    if (!hasOwn(obj, key)) continue;
    if (!isRealIsoDate(obj[key])) findings.add("COT011", file, line, "date field is not a real ISO 8601 calendar value");
  }
}

function segmentText(seg, file, line, findings, out, inheritedConfidence) {
  if (typeof seg === "string") {
    if (seg.trim()) out.push({ text: seg, confidence: inheritedConfidence, final: true, source: "segment" });
    return;
  }
  if (!isObject(seg)) {
    findings.add("COT014", file, line, "transcript segment must be an object or string");
    return;
  }
  checkRetention(seg, file, line, findings);
  checkDates(seg, file, line, findings);
  const conf = readConfidence(seg, file, line, findings);
  const confidence = conf !== null ? conf : inheritedConfidence;
  let textKey = null;
  for (const k of ["transcript", "text"]) if (hasOwn(seg, k)) { textKey = k; break; }
  if (textKey === null) {
    findings.add("COT001", file, line, "transcript segment has no transcript text");
    return;
  }
  if (typeof seg[textKey] !== "string") {
    findings.add("COT014", file, line, "transcript segment text must be a string");
    return;
  }
  let final = true;
  if (hasOwn(seg, "final")) {
    if (typeof seg.final !== "boolean") {
      findings.add("COT014", file, line, "segment final flag must be a boolean");
    } else {
      final = seg.final;
    }
  }
  if (hasOwn(seg, "time")) {
    const t = seg.time;
    if (!isObject(t)) findings.add("COT014", file, line, "segment time must be an object");
    else {
      for (const k of ["start", "end"]) {
        if (hasOwn(t, k) && (typeof t[k] !== "number" || !Number.isFinite(t[k]) || t[k] < 0)) {
          findings.add("COT014", file, line, "segment time values must be non negative numbers");
        }
      }
    }
  }
  if (hasOwn(seg, "speakerId") && (typeof seg.speakerId !== "number" || !Number.isInteger(seg.speakerId))) {
    findings.add("COT014", file, line, "speakerId must be an integer");
  }
  if (hasOwn(seg, "participant")) {
    const p = seg.participant;
    if (!isObject(p)) findings.add("COT014", file, line, "participant must be an object");
    else if (hasOwn(p, "channel") && (typeof p.channel !== "number" || !Number.isInteger(p.channel) || p.channel < 0)) {
      findings.add("COT014", file, line, "participant channel must be a non negative integer");
    }
  }
  if (hasOwn(seg, "delimiterBefore") && typeof seg.delimiterBefore !== "string") {
    findings.add("COT014", file, line, "delimiterBefore must be a string");
  }
  let speaker = null;
  for (const k of ["speaker", "role"]) {
    if (hasOwn(seg, k)) {
      if (typeof seg[k] !== "string") findings.add("COT014", file, line, "speaker must be a string");
      else speaker = seg[k];
    }
  }
  const delimiterBefore = hasOwn(seg, "delimiterBefore") && typeof seg.delimiterBefore === "string" ? seg.delimiterBefore : null;
  out.push({ text: seg[textKey], confidence, final, speaker, source: "segment", delimiterBefore });
  // A segment can carry both transcript and text. Scan both so neither can hide a red flag.
  for (const k of ["transcript", "text"]) {
    if (k !== textKey && hasOwn(seg, k)) {
      if (typeof seg[k] !== "string") findings.add("COT014", file, line, "transcript segment text must be a string");
      else if (seg[k].trim()) out.push({ text: seg[k], confidence, final, speaker, source: "segment", delimiterBefore: " " });
    }
  }
}

function factsInto(facts, file, line, findings, out, inheritedConfidence) {
  if (!Array.isArray(facts)) {
    findings.add("COT014", file, line, "facts must be an array");
    return;
  }
  for (const f of facts) {
    if (!isObject(f)) {
      findings.add("COT014", file, line, "fact must be an object");
      continue;
    }
    if (!hasOwn(f, "text") || typeof f.text !== "string") {
      findings.add("COT014", file, line, "fact text must be a string");
      continue;
    }
    if (hasOwn(f, "isDiscarded") && typeof f.isDiscarded !== "boolean") {
      findings.add("COT014", file, line, "fact isDiscarded must be a boolean");
    }
    const conf = readConfidence(f, file, line, findings);
    // Discarded facts are still scanned: a wrongly discarded red flag must not be lost.
    out.push({ text: f.text, confidence: conf !== null ? conf : inheritedConfidence, final: true, source: "fact" });
  }
}

function fhirTextInto(bundle, file, line, findings, out, depth) {
  if (depth > 8) {
    findings.add("COT009", file, line, "FHIR bundle nesting is too deep");
    return;
  }
  if (!isObject(bundle)) {
    findings.add("COT014", file, line, "FHIR bundle must be an object");
    return;
  }
  if (hasOwn(bundle, "bundle") && !hasOwn(bundle, "resourceType")) {
    fhirTextInto(bundle.bundle, file, line, findings, out, depth + 1);
    return;
  }
  if (bundle.resourceType !== "Bundle") {
    findings.add("COT014", file, line, "FHIR input must be a Bundle");
    return;
  }
  if (!Array.isArray(bundle.entry)) {
    findings.add("COT014", file, line, "FHIR Bundle entry must be an array");
    return;
  }
  const visit = (node, d, key) => {
    if (d > MAX_JSON_DEPTH) return;
    if (typeof node === "string") {
      if (["text", "display", "valueString", "div", "description"].includes(key)) {
        const stripped = key === "div" ? node.replace(/<[^>]*>/g, " ") : node;
        out.push({ text: stripped, confidence: null, final: true, source: "fhir" });
      }
      return;
    }
    if (Array.isArray(node)) {
      for (const item of node) visit(item, d + 1, key);
      return;
    }
    if (!isObject(node)) return;
    for (const k of Object.keys(node)) visit(node[k], d + 1, k);
  };
  for (const e of bundle.entry) {
    if (!isObject(e)) {
      findings.add("COT014", file, line, "FHIR Bundle entry item must be an object");
      continue;
    }
    if (hasOwn(e, "resource")) visit(e.resource, 0, "");
  }
}

function streamEventInto(ev, file, line, findings, out, inheritedConfidence) {
  const type = ev.type;
  if (typeof type !== "string" || !STREAM_EVENT_TYPES.has(type)) {
    findings.add("COT014", file, line, "stream event type is not a documented Corti streams type");
    return;
  }
  if (type === "transcript") {
    if (!Array.isArray(ev.data)) {
      findings.add("COT014", file, line, "stream transcript event data must be an array");
      return;
    }
    for (const seg of ev.data) segmentText(seg, file, line, findings, out, inheritedConfidence);
    return;
  }
  if (type === "facts") {
    factsInto(ev.fact !== undefined && !hasOwn(ev, "facts") ? ev.fact : ev.facts, file, line, findings, out, inheritedConfidence);
    return;
  }
  if (type === "error" || type === "CONFIG_DENIED" || type === "CONFIG_TIMEOUT" || type === "CONFIG_NOT_PROVIDED") {
    findings.add("COT016", file, line, "stream reported an error or configuration failure, so the transcript may be incomplete");
  }
}

function assistantEventInto(ev, file, line, findings, out, inheritedConfidence) {
  if (ev.event !== "recording.transcriptReceived") {
    findings.add("COT014", file, line, "assistant event is not a supported transcript event");
    return;
  }
  const p = ev.payload;
  if (!isObject(p)) {
    findings.add("COT014", file, line, "assistant event payload must be an object");
    return;
  }
  if (!hasOwn(p, "transcript")) {
    findings.add("COT016", file, line, "public assistant payload has no transcript text");
    return;
  }
  if (typeof p.transcript !== "string") {
    findings.add("COT014", file, line, "assistant payload transcript must be a string");
    return;
  }
  out.push({ text: p.transcript, confidence: inheritedConfidence, final: true, source: "assistant" });
  if (hasOwn(p, "interaction") && isObject(p.interaction) && hasOwn(p.interaction, "facts")) {
    factsInto(p.interaction.facts, file, line, findings, out, inheritedConfidence);
  }
}

function listInto(list, file, line, findings, out, inheritedConfidence, kind) {
  if (!Array.isArray(list)) {
    findings.add("COT014", file, line, kind + " must be an array");
    return;
  }
  if (list.length > MAX_SEGMENTS) {
    findings.add("COT009", file, line, kind + " exceeds " + MAX_SEGMENTS + " entries");
    return;
  }
  for (const item of list) {
    if (isObject(item) && hasOwn(item, "type") && !hasOwn(item, "transcript") && !hasOwn(item, "text")) {
      streamEventInto(item, file, line, findings, out, inheritedConfidence);
    } else if (isObject(item) && hasOwn(item, "event")) {
      assistantEventInto(item, file, line, findings, out, inheritedConfidence);
    } else {
      segmentText(item, file, line, findings, out, inheritedConfidence);
    }
  }
}

const KNOWN_CALL_FIELDS = new Set([
  "transcript", "turns", "segments", "events", "messages", "data", "text", "facts", "bundle", "resourceType", "type", "event",
  "payload", "confidential", "id", "callId", "call_id", "interactionId", "startedAt", "started_at", "timestamp", "recordedAt",
  "createdAt", "endedAt", "callTime", "confidence", "asrConfidence", "asr_confidence", "retentionPolicy", "retention_policy",
  "X-Corti-Retention-Policy", "x-corti-retention-policy", "headers", "final", "speakerId", "participant", "delimiterBefore",
  "time", "speaker", "role", "channel", "language", "primaryLanguage", "source", "metadata", "entry", "usageInfo",
  "caller", "patient", "callbackNumber", "reason",
]);

// Every string anywhere in a value, plus object keys, so no field can hide a red flag.
function shortLeafText(item) {
  if (typeof item === "string") {
    const t = item.trim();
    if (!t) return null;
    if (t.length <= 48 && t.split(/\s+/).length <= 3) return t;
    return null;
  }
  if (!isObject(item)) return null;
  for (const k of ["word", "text", "transcript", "token"]) {
    if (typeof item[k] === "string") {
      const t = item[k].trim();
      if (t && t.length <= 48 && t.split(/\s+/).length <= 3) return t;
    }
  }
  return null;
}

function flushShortJoin(pieces, out) {
  if (pieces.length < 2) {
    pieces.length = 0;
    return;
  }
  const spaced = pieces.join(" ");
  const glued = pieces.join("");
  if (spaced.trim()) out.push(spaced);
  if (glued !== spaced && glued.trim()) out.push(glued);
  pieces.length = 0;
}

function collectStrings(node, out, depth) {
  if (depth > MAX_JSON_DEPTH + 2) return;
  if (typeof node === "string") {
    if (node.trim()) out.push(node);
    return;
  }
  if (Array.isArray(node)) {
    const pieces = [];
    for (const item of node) {
      collectStrings(item, out, depth + 1);
      const piece = shortLeafText(item);
      if (piece === null) flushShortJoin(pieces, out);
      else pieces.push(piece);
    }
    flushShortJoin(pieces, out);
    return;
  }
  if (!isObject(node)) return;
  for (const k of Object.keys(node)) {
    if (k.trim()) out.push(k);
    collectStrings(node[k], out, depth + 1);
  }
}

// Adjacent transcript segments are joined so a red flag split across a segment boundary is seen.
// Three joins are scanned: the delimiterBefore join, a single space join, and a no separator join
// for sub word splits. The lowest segment confidence is carried onto each joined text.
function joinedSegmentTexts(segments) {
  const parts = segments.filter((s) => s.source === "segment" || s.source === "transcript" || s.source === "text" || s.source === "assistant");
  if (parts.length < 2) return [];
  let byDelimiter = parts[0].text;
  let bySpace = parts[0].text;
  let byNone = parts[0].text;
  let conf = null;
  for (let i = 0; i < parts.length; i++) {
    const c = parts[i].confidence;
    if (typeof c === "number") conf = conf === null ? c : Math.min(conf, c);
    if (i === 0) continue;
    const d = typeof parts[i].delimiterBefore === "string" ? parts[i].delimiterBefore : " ";
    byDelimiter += d + parts[i].text;
    bySpace += " " + parts[i].text;
    byNone += parts[i].text;
  }
  const texts = [];
  for (const t of [byDelimiter, bySpace, byNone]) if (!texts.includes(t)) texts.push(t);
  return texts.map((t) => ({ text: t, confidence: conf }));
}

function extractCall(call, file, line, findings) {
  const out = [];
  if (!isObject(call)) {
    findings.add("COT001", file, line, "call record is not a JSON object");
    return { segments: out, confidence: null };
  }
  checkRetention(call, file, line, findings);
  checkDates(call, file, line, findings);
  const confidence = readConfidence(call, file, line, findings);

  for (const key of Object.keys(call)) {
    if (!KNOWN_CALL_FIELDS.has(key) && !WRAPPER_KEYS.includes(key)) {
      // Unknown fields are allowed only if they carry no text that could hide a red flag.
      if (typeof call[key] === "string" && call[key].trim().length > 0 && key !== "note") {
        findings.add("COT014", file, line, "unknown field may carry unchecked clinical text");
      }
    }
  }

  let contentFields = 0;
  if (hasOwn(call, "transcript")) {
    contentFields++;
    if (typeof call.transcript !== "string") findings.add("COT014", file, line, "transcript must be a string");
    else if (call.transcript.trim()) out.push({ text: call.transcript, confidence, final: call.final === false ? false : true, source: "transcript" });
    if (hasOwn(call, "final") && typeof call.final !== "boolean") findings.add("COT014", file, line, "final flag must be a boolean");
  }
  if (hasOwn(call, "text") && hasOwn(call, "transcript")) {
    if (typeof call.text !== "string") findings.add("COT014", file, line, "text must be a string");
    else if (call.text.trim()) out.push({ text: call.text, confidence, final: true, source: "text" });
  }
  if (hasOwn(call, "text") && !hasOwn(call, "transcript")) {
    contentFields++;
    if (typeof call.text !== "string") findings.add("COT014", file, line, "text must be a string");
    else if (call.text.trim()) out.push({ text: call.text, confidence, final: true, source: "text" });
  }
  for (const key of ["turns", "segments", "messages"]) {
    if (!hasOwn(call, key)) continue;
    contentFields++;
    listInto(call[key], file, line, findings, out, confidence, key);
  }
  if (hasOwn(call, "events")) {
    contentFields++;
    if (!Array.isArray(call.events)) findings.add("COT014", file, line, "events must be an array");
    else {
      if (call.events.length > MAX_SEGMENTS) findings.add("COT009", file, line, "events exceeds " + MAX_SEGMENTS + " entries");
      for (const ev of call.events) {
        if (!isObject(ev)) {
          findings.add("COT014", file, line, "event must be an object");
          continue;
        }
        if (hasOwn(ev, "event")) assistantEventInto(ev, file, line, findings, out, confidence);
        else streamEventInto(ev, file, line, findings, out, confidence);
      }
    }
  }
  if (hasOwn(call, "type") && !hasOwn(call, "resourceType") && !hasOwn(call, "bundle")) {
    contentFields++;
    streamEventInto(call, file, line, findings, out, confidence);
  }
  if (hasOwn(call, "event")) {
    contentFields++;
    assistantEventInto(call, file, line, findings, out, confidence);
  }
  if (hasOwn(call, "data") && !hasOwn(call, "type")) {
    contentFields++;
    listInto(call.data, file, line, findings, out, confidence, "data");
  }
  if (hasOwn(call, "facts")) {
    factsInto(call.facts, file, line, findings, out, confidence);
  }
  if (hasOwn(call, "bundle") || call.resourceType === "Bundle") {
    contentFields++;
    fhirTextInto(hasOwn(call, "bundle") ? call.bundle : call, file, line, findings, out, 0);
  }
  if (contentFields === 0 && !hasOwn(call, "facts")) {
    findings.add("COT001", file, line, "call record has no transcript, turns, events, or FHIR bundle");
  }
  return { segments: out, confidence };
}

// ---------------------------------------------------------------------------
// Document structure: wrappers, arrays, JSONL
// ---------------------------------------------------------------------------

function collectCalls(value, file, line, findings, out, depth, inArray, extras = []) {
  if (depth > MAX_JSON_DEPTH) {
    findings.add("COT009", file, line, "wrapper nesting is deeper than " + MAX_JSON_DEPTH);
    return;
  }
  if (value === null) {
    findings.add("COT001", file, line, "record is null, not a call object");
    return;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) findings.add("COT001", file, line, "record list is empty");
    for (const item of value) collectCalls(item, file, line, findings, out, depth + 1, true, extras);
    return;
  }
  if (!isObject(value)) {
    findings.add("COT001", file, line, "record is not a JSON object");
    return;
  }
  const present = WRAPPER_KEYS.filter((k) => hasOwn(value, k));
  if (present.length === 0) {
    out.push({ call: value, file, line, extras });
    return;
  }
  // Strings beside a call list (wrapper siblings) belong to the calls inside it.
  const sibling = extras.slice();
  for (const key of Object.keys(value)) {
    if (present.includes(key)) continue;
    if (key.trim()) sibling.push(key);
    collectStrings(value[key], sibling, 0);
  }
  if (present.length > 1) findings.add("COT010", file, line, "document has more than one call list");
  const isCall = looksLikeCall(value);
  if (isCall) findings.add("COT010", file, line, "object cannot be both a wrapper and a call record");
  if (depth > 0 || inArray) {
    // Nested wrappers are ambiguous; still descend so nothing inside is skipped.
    findings.add("COT010", file, line, "nested call list wrapper is not allowed");
  }
  if (isCall) out.push({ call: value, file, line, extras: sibling });
  for (const key of present) {
    const inner = value[key];
    if (!Array.isArray(inner)) {
      findings.add("COT010", file, line, "call list must be an array");
      if (isObject(inner) || Array.isArray(inner)) collectCalls(inner, file, line, findings, out, depth + 1, false, sibling);
      continue;
    }
    if (inner.length === 0) findings.add("COT001", file, line, "call list is empty");
    for (const item of inner) collectCalls(item, file, line, findings, out, depth + 1, true, sibling);
  }
  // Wrapper metadata such as retention policy applies to every call.
  checkRetention(value, file, line, findings);
}

function parseDocument(text, file, line, findings) {
  if (nestingTooDeep(text)) {
    findings.add("COT009", file, line, "JSON nesting is deeper than " + MAX_JSON_DEPTH);
    return PARSE_FAILED;
  }
  if (hasDuplicateKeys(text)) findings.add("COT008", file, line, "duplicate JSON key");
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    findings.add("COT001", file, line, "document is not valid JSON");
    return PARSE_FAILED;
  }
  return toNullProto(parsed, 0);
}

function isStreamLine(obj) {
  return isObject(obj) && ((hasOwn(obj, "type") && typeof obj.type === "string" && STREAM_EVENT_TYPES.has(obj.type)) || hasOwn(obj, "event"));
}

function inspectText(text, file, findings, jsonl, calls) {
  if (text.trim() === "") {
    findings.add("COT001", file, 1, "document is empty");
    return;
  }
  if (!jsonl) {
    const parsed = parseDocument(text, file, 1, findings);
    if (parsed === PARSE_FAILED) return;
    walkStructure(parsed, file, 1, findings, 0, "");
    if (parsed === null) {
      findings.add("COT001", file, 1, "document is null, not an object or array");
      return;
    }
    collectCalls(parsed, file, 1, findings, calls, 0, false);
    return;
  }
  const lines = text.split("\n");
  const parsedLines = [];
  let count = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(new RegExp("\\r" + END), "").trim();
    if (!line) continue;
    count++;
    if (count > MAX_SEGMENTS) {
      findings.add("COT009", file, i + 1, "JSONL line count exceeds " + MAX_SEGMENTS);
      return;
    }
    const parsed = parseDocument(line, file, i + 1, findings);
    if (parsed === PARSE_FAILED) continue;
    walkStructure(parsed, file, i + 1, findings, 0, "");
    if (parsed === null) {
      findings.add("COT001", file, i + 1, "line is null, not a record");
      continue;
    }
    parsedLines.push({ value: parsed, line: i + 1 });
  }
  if (count === 0) {
    findings.add("COT001", file, 1, "document has no records");
    return;
  }
  const streamLines = parsedLines.filter((p) => isStreamLine(p.value));
  if (streamLines.length > 0 && streamLines.length === parsedLines.length) {
    // A streaming turn log: all stream events belong to one call.
    const events = [];
    for (const p of parsedLines) {
      if (Array.isArray(p.value)) {
        findings.add("COT010", file, p.line, "stream log line must be one event object");
        continue;
      }
      events.push(p.value);
    }
    calls.push({ call: toNullProto({ events }, 0), file, line: 1 });
    return;
  }
  if (streamLines.length > 0) {
    findings.add("COT010", file, 1, "JSONL mixes stream events and call records");
  }
  for (const p of parsedLines) collectCalls(p.value, file, p.line, findings, calls, 0, false);
}

// ---------------------------------------------------------------------------
// File safety
// ---------------------------------------------------------------------------

function looksBinary(buf) {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function hasDotDot(input) {
  return String(input).split(/[\\/]/).some((p) => p === "..");
}

function hasUnsafePathChars(input) {
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c === 0 || isUnsafeCode(c)) return true;
  }
  return false;
}

function readRegularFile(full, rel, maxBytes, findings) {
  let st;
  try {
    st = fs.lstatSync(full);
  } catch {
    return { error: "path does not exist or cannot be read" };
  }
  if (st.isSymbolicLink()) return { error: "path is a symlink, and symlinks are not followed" };
  if (!st.isFile()) return { error: "path is not a regular file" };
  if (st.nlink > 1) return { error: "path is a hardlink, and hardlinks are rejected" };
  if (st.size > maxBytes) {
    findings.add("COT009", rel, 1, "file is larger than " + maxBytes + " bytes");
    return { blocked: true };
  }
  let fd;
  try {
    fd = fs.openSync(full, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) return { error: "path is not a regular file" };
    if (fst.nlink > 1) return { error: "path is a hardlink, and hardlinks are rejected" };
    if (fst.size > maxBytes) {
      findings.add("COT009", rel, 1, "file is larger than " + maxBytes + " bytes");
      return { blocked: true };
    }
    const buf = Buffer.alloc(Math.min(fst.size, maxBytes) + 1);
    let n = 0;
    while (n < buf.length) {
      const r = fs.readSync(fd, buf, n, buf.length - n, n);
      if (r === 0) break;
      n += r;
    }
    const data = buf.subarray(0, n);
    if (data.length > maxBytes) {
      findings.add("COT009", rel, 1, "file is larger than " + maxBytes + " bytes");
      return { blocked: true };
    }
    if (looksBinary(data)) {
      findings.add("COT001", rel, 1, "file is binary, not JSON");
      return { blocked: true };
    }
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(data);
    } catch {
      findings.add("COT001", rel, 1, "file is not valid UTF-8");
      return { blocked: true };
    }
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    return { text };
  } catch (err) {
    const code = err && err.code ? err.code : "";
    if (code === "ELOOP") return { error: "path is a symlink, and symlinks are not followed" };
    return { error: "path cannot be read" };
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function walkDir(rootReal, findings) {
  const files = [];
  const stack = [{ dir: rootReal, depth: 0 }];
  while (stack.length) {
    const { dir, depth } = stack.pop();
    if (depth > MAX_DIR_DEPTH) return { error: "directory depth exceeds " + MAX_DIR_DEPTH };
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return { error: "directory cannot be read" };
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        return { error: "directory entry cannot be read" };
      }
      if (st.isSymbolicLink()) return { error: "directory contains a symlink, and symlinks are not followed" };
      if (st.isDirectory()) {
        let real;
        try { real = fs.realpathSync(full); } catch { return { error: "directory cannot be read" }; }
        const rel = path.relative(rootReal, real);
        if (rel.startsWith("..") || path.isAbsolute(rel)) return { error: "directory leaves the scan root" };
        stack.push({ dir: real, depth: depth + 1 });
        continue;
      }
      if (!st.isFile()) return { error: "directory contains an entry that is not a regular file" };
      if (st.nlink > 1) return { error: "directory contains a hardlink, and hardlinks are rejected" };
      const ext = path.extname(ent.name).toLowerCase();
      const rel = path.relative(rootReal, full).split(path.sep).join("/");
      if (!SCAN_EXT.has(ext)) {
        if (SKIP_NAMES.has(ent.name)) continue;
        findings.add("COT001", rel, 1, "directory contains a file that is not JSON or JSONL");
        continue;
      }
      if (files.length >= MAX_FILES) return { error: "file count exceeds " + MAX_FILES };
      files.push({ full, rel });
    }
  }
  files.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return { files };
}

// ---------------------------------------------------------------------------
// Decision
// ---------------------------------------------------------------------------

function stableId(seed) {
  return crypto.createHash("sha256").update(seed).digest("hex").slice(0, 16);
}

function chooseSlot(slotHits) {
  for (const slot of ["medication_refill", "lab_review", "preventive_wellness", "follow_up", "same_day_sick"]) {
    if (slotHits.includes(slot)) return slot;
  }
  return null;
}

const SLOT_DISPLAY = Object.freeze({
  same_day_sick: "Same day sick visit",
  medication_refill: "Medication refill review",
  follow_up: "Follow up visit",
  preventive_wellness: "Preventive wellness visit",
  lab_review: "Lab results review",
});

export function buildIntakeBundle(slot, seed) {
  const encId = "enc-" + stableId("encounter:" + seed);
  const condId = "cond-" + stableId("condition:" + seed);
  const obsId = "obs-" + stableId("observation:" + seed);
  const patId = "pat-" + stableId("patient:" + seed);
  const confirmExt = [{
    url: "https://intergalacticunlimited.com/fhir/StructureDefinition/requires-staff-confirmation",
    valueBoolean: true,
  }];
  return {
    resourceType: "Bundle",
    type: "collection",
    entry: [
      {
        fullUrl: "urn:uuid:" + patId,
        resource: {
          resourceType: "Patient",
          id: patId,
          meta: { tag: [{ system: "https://intergalacticunlimited.com/fhir/tags", code: "de-identified" }] },
        },
      },
      {
        fullUrl: "urn:uuid:" + encId,
        resource: {
          resourceType: "Encounter",
          id: encId,
          status: "planned",
          class: { system: "http://terminology.hl7.org/CodeSystem/v3-ActCode", code: "VR", display: "virtual" },
          priority: { coding: [{ system: "http://terminology.hl7.org/CodeSystem/v3-ActPriority", code: "R", display: "routine" }] },
          type: [{ text: SLOT_DISPLAY[slot] || slot }],
          subject: { reference: "urn:uuid:" + patId },
          extension: confirmExt,
        },
      },
      {
        fullUrl: "urn:uuid:" + condId,
        resource: {
          resourceType: "Condition",
          id: condId,
          clinicalStatus: { coding: [{ system: "http://terminology.hl7.org/CodeSystem/condition-clinical", code: "active" }] },
          verificationStatus: { coding: [{ system: "http://terminology.hl7.org/CodeSystem/condition-ver-status", code: "unconfirmed" }] },
          category: [{ coding: [{ system: "http://terminology.hl7.org/CodeSystem/condition-category", code: "encounter-diagnosis" }] }],
          code: { text: "Pre visit intake reason pending staff confirmation" },
          subject: { reference: "urn:uuid:" + patId },
          encounter: { reference: "urn:uuid:" + encId },
          extension: confirmExt,
        },
      },
      {
        fullUrl: "urn:uuid:" + obsId,
        resource: {
          resourceType: "Observation",
          id: obsId,
          status: "preliminary",
          category: [{ coding: [{ system: "http://terminology.hl7.org/CodeSystem/observation-category", code: "survey" }] }],
          code: { text: "Overflow call intake slot type" },
          subject: { reference: "urn:uuid:" + patId },
          encounter: { reference: "urn:uuid:" + encId },
          valueString: slot,
          extension: confirmExt,
        },
      },
    ],
  };
}

export function validateIntakeBundle(bundle) {
  const errors = [];
  if (!isObject(bundle) || bundle.resourceType !== "Bundle" || bundle.type !== "collection") errors.push("bundle shape");
  const entries = isObject(bundle) && Array.isArray(bundle.entry) ? bundle.entry : [];
  const types = entries.map((e) => (isObject(e) && isObject(e.resource) ? e.resource.resourceType : null));
  for (const t of ["Patient", "Encounter", "Condition", "Observation"]) if (!types.includes(t)) errors.push("missing " + t);
  const urls = new Set(entries.map((e) => e && e.fullUrl));
  for (const e of entries) {
    const r = e && e.resource;
    if (!isObject(r)) { errors.push("entry resource"); continue; }
    if (typeof r.id !== "string" || !new RegExp("^[A-Za-z0-9\\-.]{1,64}" + END).test(r.id)) errors.push("resource id");
    for (const phi of ["name", "telecom", "address", "birthDate", "identifier"]) if (hasOwn(r, phi)) errors.push("phi field " + phi);
    if (r.resourceType === "Encounter") {
      if (r.status !== "planned") errors.push("encounter status");
      if (!isObject(r.class) || r.class.code !== "VR") errors.push("encounter class");
    }
    if (r.resourceType === "Observation") {
      if (r.status !== "preliminary") errors.push("observation status");
      if (!SLOT_TYPES.includes(r.valueString)) errors.push("observation slot");
    }
    if (r.resourceType === "Condition") {
      const vs = r.verificationStatus && Array.isArray(r.verificationStatus.coding) ? r.verificationStatus.coding[0] : null;
      if (!vs || vs.code !== "unconfirmed") errors.push("condition verification");
    }
    if (r.resourceType !== "Patient") {
      const ext = Array.isArray(r.extension) ? r.extension : [];
      if (!ext.some((x) => isObject(x) && x.valueBoolean === true && new RegExp("requires-staff-confirmation" + END).test(String(x.url)))) errors.push("confirmation extension");
      for (const ref of [r.subject, r.encounter]) {
        if (ref !== undefined && (!isObject(ref) || !urls.has(ref.reference))) errors.push("broken reference");
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function decideCall(entry, findings) {
  const before = findings.list.length;
  const { segments, confidence } = extractCall(entry.call, entry.file, entry.line, findings);
  const scan = { mentions: [], slotHits: [], unfoldedLetters: false };
  let finalChars = 0;
  let interimOnly = segments.length > 0;
  for (const seg of segments) {
    if (seg.final) {
      interimOnly = false;
      finalChars += seg.text.trim().length;
    }
    const conf = seg.confidence !== null && seg.confidence !== undefined ? seg.confidence : confidence;
    scanClinicalText(seg.text, conf, seg.source, scan);
  }
  for (const joined of joinedSegmentTexts(segments)) {
    scanClinicalText(joined.text, joined.confidence, "joined_segments", scan);
  }
  // Scan every string leaf and key in the call record, including note, reason, metadata,
  // shadowed text fields, nested objects and arrays, and FHIR entries without a resource.
  const leaves = [];
  collectStrings(entry.call, leaves, 0);
  for (const extra of Array.isArray(entry.extras) ? entry.extras : []) leaves.push(extra);
  for (const leaf of leaves) {
    scanClinicalText(leaf, confidence, "field", scan);
  }
  const structural = findings.list.length > before;
  const reasons = [];
  let decision = DECISIONS.ROUTINE;

  const affirmed911 = scan.mentions.filter((m) => m.level === "911" && m.classification === "affirmed");
  const affirmedNurse = scan.mentions.filter((m) => m.level === "nurse" && m.classification === "affirmed");
  const ambiguous = scan.mentions.filter((m) => m.classification === "ambiguous");
  const lowConfMentions = scan.mentions.filter((m) => m.lowConfidence);

  if (affirmed911.length) {
    decision = DECISIONS.EMERGENCY;
    for (const m of affirmed911) {
      findings.add("COT002", entry.file, entry.line, "emergency red flag present: " + m.rule);
      reasons.push("Emergency red flag: " + m.rule.replace(/_/g, " "));
    }
  }
  if (ambiguous.length) {
    if (decision !== DECISIONS.EMERGENCY) decision = ambiguous.some((m) => m.level === "911") ? DECISIONS.EMERGENCY : DECISIONS.NURSE;
    for (const m of ambiguous) {
      findings.add("COT003", entry.file, entry.line, "negation or certainty around a red flag is ambiguous: " + m.rule);
      reasons.push("Ambiguous wording around red flag: " + m.rule.replace(/_/g, " "));
    }
  }
  if (lowConfMentions.length) {
    if (decision !== DECISIONS.EMERGENCY) decision = lowConfMentions.some((m) => m.level === "911") ? DECISIONS.EMERGENCY : DECISIONS.NURSE;
    for (const m of lowConfMentions) {
      findings.add("COT004", entry.file, entry.line, "red flag mentioned in low confidence speech recognition text: " + m.rule);
      reasons.push("Low confidence transcript mentions red flag: " + m.rule.replace(/_/g, " "));
    }
  }
  if (affirmedNurse.length) {
    if (decision === DECISIONS.ROUTINE) decision = DECISIONS.NURSE;
    for (const m of affirmedNurse) {
      findings.add("COT005", entry.file, entry.line, "urgent symptom needs nurse review: " + m.rule);
      reasons.push("Urgent symptom: " + m.rule.replace(/_/g, " "));
    }
  }
  if (typeof confidence === "number" && confidence < LOW_CONFIDENCE && decision === DECISIONS.ROUTINE) {
    decision = DECISIONS.NURSE;
    findings.add("COT006", entry.file, entry.line, "overall speech recognition confidence is below " + LOW_CONFIDENCE);
    reasons.push("Overall transcript confidence is low");
  }
  if (scan.unfoldedLetters) {
    findings.add("COT012", entry.file, entry.line, "text contains letters outside Latin script that could hide a red flag");
    reasons.push("Text contains unfolded non Latin letters");
    if (decision === DECISIONS.ROUTINE) decision = DECISIONS.NURSE;
  }
  if (segments.length === 0 || finalChars === 0 || interimOnly) {
    if (!structural) findings.add("COT016", entry.file, entry.line, "call has no final transcript text");
    reasons.push("Transcript is empty or incomplete");
    if (decision === DECISIONS.ROUTINE) decision = DECISIONS.NURSE;
  }
  if (findings.list.length > before && decision === DECISIONS.ROUTINE) {
    decision = DECISIONS.NURSE;
    reasons.push("Input failed strict validation");
  }
  if (structural && !reasons.includes("Input failed strict validation")) reasons.push("Input failed strict validation");

  let slot = null;
  let bundle = null;
  if (decision === DECISIONS.ROUTINE) {
    slot = chooseSlot(scan.slotHits);
    if (!slot) {
      decision = DECISIONS.NURSE;
      findings.add("COT016", entry.file, entry.line, "routine slot type could not be determined from the transcript");
      reasons.push("Reason for call does not match a routine slot type");
    } else {
      const seed = entry.file + ":" + entry.line + ":" + slot + ":" + segments.map((s) => s.text).join(" ");
      bundle = buildIntakeBundle(slot, seed);
      const v = validateIntakeBundle(bundle);
      if (!v.ok) {
        decision = DECISIONS.NURSE;
        slot = null;
        bundle = null;
        findings.add("COT001", entry.file, entry.line, "generated intake packet failed validation");
        reasons.push("Intake packet failed validation");
      }
    }
  }

  const result = {
    file: redactFileLabel(entry.file),
    line: entry.line,
    decision,
    exit_code: decision === DECISIONS.ROUTINE ? 0 : 2,
    segments_scanned: segments.length,
    red_flag_mentions: scan.mentions.map((m) => ({ rule: m.rule, level: m.level, classification: m.classification, source: m.source })),
  };
  if (decision === DECISIONS.ROUTINE) {
    result.slot_type = slot;
    result.requiresStaffConfirmation = true;
    result.intake_packet = bundle;
  } else {
    result.escalation_brief = {
      decision,
      action: decision === DECISIONS.EMERGENCY
        ? "Transfer to a human now and direct the caller to emergency services or 911 per clinic protocol. Do not book."
        : "Transfer to a nurse now for live triage. Do not book automatically.",
      reasons: [...new Set(reasons)],
      auto_booking_allowed: false,
      requiresClinicianReview: true,
    };
  }
  return result;
}

function overallFrom(results, findings) {
  let decision = DECISIONS.ROUTINE;
  for (const r of results) {
    if (r.decision === DECISIONS.EMERGENCY) decision = DECISIONS.EMERGENCY;
    else if (r.decision === DECISIONS.NURSE && decision !== DECISIONS.EMERGENCY) decision = DECISIONS.NURSE;
  }
  if (findings.list.some((f) => f.severity === "fail_closed") && decision === DECISIONS.ROUTINE) decision = DECISIONS.NURSE;
  if (results.length === 0 && decision === DECISIONS.ROUTINE) decision = DECISIONS.NURSE;
  return decision;
}

function buildReport(results, findings, filesScanned, started, inputError) {
  const decision = inputError ? DECISIONS.NURSE : overallFrom(results, findings);
  const elapsed = Number(process.hrtime.bigint() - started) / 1e6;
  const report = {
    tool: TOOL,
    version: VERSION,
    decision,
    exit_code: decision === DECISIONS.ROUTINE ? 0 : 2,
    retention_policy: RETENTION_POLICY,
    retention_header: RETENTION_HEADER + ": " + RETENTION_POLICY,
    auto_booking_allowed: decision === DECISIONS.ROUTINE,
    files_scanned: filesScanned,
    calls_scanned: results.length,
    calls: results,
    findings: findings.list,
    finding_count: findings.list.length,
    elapsed_ms: Math.round(elapsed * 1000) / 1000,
  };
  if (decision !== DECISIONS.ROUTINE) {
    const reasons = [];
    if (inputError) reasons.push(inputError);
    for (const r of results) if (r.escalation_brief) for (const x of r.escalation_brief.reasons) reasons.push(x);
    if (findings.list.some((f) => f.severity === "fail_closed")) reasons.push("Input failed strict validation");
    if (results.length === 0 && !inputError) reasons.push("No call record could be evaluated");
    report.escalation_brief = {
      decision,
      action: decision === DECISIONS.EMERGENCY
        ? "Transfer to a human now and direct the caller to emergency services or 911 per clinic protocol. Do not book."
        : "Transfer to a nurse now for live triage. Do not book automatically.",
      reasons: [...new Set(reasons)].map((x) => clean(x)),
      auto_booking_allowed: false,
      requiresClinicianReview: true,
    };
  }
  if (inputError) report.input_error = clean(inputError);
  return sanitizeJson(report);
}

export function triagePath(target, options = {}) {
  const started = process.hrtime.bigint();
  const findings = new Findings();
  const calls = [];
  let filesScanned = 0;
  const rootDir = options.rootDir || process.cwd();

  const fail = (message) => buildReport([], findings, filesScanned, started, message);

  if (typeof target !== "string" || target.length === 0) return fail("path is required");
  if (target.length > 4096) return fail("path is too long");
  if (hasUnsafePathChars(target)) return fail("path contains a control or bidirectional character");
  if (target.startsWith("-")) return fail("path looks like an option");
  if (hasDotDot(target)) return fail("path traversal is rejected");

  let rootReal;
  try {
    rootReal = fs.realpathSync(path.resolve(rootDir));
  } catch {
    return fail("root directory cannot be resolved");
  }
  const candidate = path.resolve(rootReal, target);
  const relLex = path.relative(rootReal, candidate);
  if (relLex.startsWith("..") || path.isAbsolute(relLex)) return fail("path leaves the allowed root");

  let st;
  try {
    st = fs.lstatSync(candidate);
  } catch {
    return fail("path does not exist or cannot be read");
  }
  if (st.isSymbolicLink()) return fail("path is a symlink, and symlinks are not followed");
  let real;
  try {
    real = fs.realpathSync(candidate);
  } catch {
    return fail("path cannot be resolved");
  }
  const relReal = path.relative(rootReal, real);
  if (relReal.startsWith("..") || path.isAbsolute(relReal)) return fail("resolved path leaves the allowed root");

  const files = [];
  let dirMode = false;
  if (st.isDirectory()) {
    dirMode = true;
    const walked = walkDir(real, findings);
    if (walked.error) return fail(walked.error);
    for (const f of walked.files) files.push(f);
    if (files.length === 0 && findings.list.length === 0) return fail("directory has no JSON or JSONL files");
  } else if (st.isFile()) {
    if (st.nlink > 1) return fail("path is a hardlink, and hardlinks are rejected");
    const ext = path.extname(real).toLowerCase();
    if (!SCAN_EXT.has(ext)) return fail("file is not JSON or JSONL");
    files.push({ full: real, rel: path.basename(real) });
  } else {
    return fail("path is not a regular file or directory");
  }

  for (const file of files) {
    const read = readRegularFile(file.full, file.rel, dirMode ? MAX_DIR_FILE_BYTES : MAX_FILE_BYTES, findings);
    if (read.error) return fail(read.error + " (" + redactFileLabel(file.rel) + ")");
    if (read.blocked) continue;
    filesScanned++;
    const ext = path.extname(file.rel).toLowerCase();
    inspectText(read.text, file.rel, findings, ext === ".jsonl" || ext === ".ndjson", calls);
  }
  if (calls.length > MAX_CALLS) findings.add("COT009", ".", 1, "call count exceeds " + MAX_CALLS);

  const results = [];
  for (const entry of calls.slice(0, MAX_CALLS)) results.push(decideCall(entry, findings));
  downgradeRoutineCalls(results, findings);
  return buildReport(results, findings, filesScanned, started, null);
}

// Document level validation failures (duplicate keys, pollution keys, unsafe characters,
// wrapper retention) must also remove any routine packet from individual call results.
function downgradeRoutineCalls(results, findings) {
  if (!findings.list.some((f) => f.severity === "fail_closed")) return;
  for (const r of results) {
    if (r.decision !== DECISIONS.ROUTINE) continue;
    r.decision = DECISIONS.NURSE;
    r.exit_code = 2;
    delete r.slot_type;
    delete r.requiresStaffConfirmation;
    delete r.intake_packet;
    r.escalation_brief = {
      decision: DECISIONS.NURSE,
      action: "Transfer to a nurse now for live triage. Do not book automatically.",
      reasons: ["Input failed strict validation"],
      auto_booking_allowed: false,
      requiresClinicianReview: true,
    };
  }
}

export function triageDocument(document, options = {}) {
  const started = process.hrtime.bigint();
  const findings = new Findings();
  const calls = [];
  const label = typeof options.label === "string" ? options.label : "inline";
  if (typeof document === "string") {
    if (Buffer.byteLength(document, "utf8") > MAX_FILE_BYTES) {
      findings.add("COT009", label, 1, "inline document exceeds " + MAX_FILE_BYTES + " bytes");
      return buildReport([], findings, 0, started, null);
    }
    const trimmedDoc = document.trim();
    const jsonl = options.jsonl === true || (trimmedDoc.includes("\n") && !(trimmedDoc.startsWith("{") && trimmedDoc.endsWith("}")) && !(trimmedDoc.startsWith("[") && trimmedDoc.endsWith("]")));
    inspectText(document, label, findings, jsonl, calls);
  } else if (document === undefined) {
    findings.add("COT001", label, 1, "inline document is missing");
  } else {
    let text;
    try {
      text = JSON.stringify(document);
    } catch {
      text = undefined;
    }
    if (typeof text !== "string") {
      findings.add("COT001", label, 1, "inline document cannot be serialized");
    } else if (Buffer.byteLength(text, "utf8") > MAX_FILE_BYTES) {
      findings.add("COT009", label, 1, "inline document exceeds " + MAX_FILE_BYTES + " bytes");
    } else {
      // Re-serialize so object inputs go through the same depth and structure checks.
      const parsed = parseDocument(text, label, 1, findings);
      if (parsed !== PARSE_FAILED) {
        walkStructure(parsed, label, 1, findings, 0, "");
        if (parsed === null) findings.add("COT001", label, 1, "document is null, not an object or array");
        else collectCalls(parsed, label, 1, findings, calls, 0, false);
      }
    }
    // Pollution keys on live objects survive JSON.stringify only if enumerable; check directly too.
    checkLiveObject(document, label, findings, 0);
  }
  const results = [];
  for (const entry of calls.slice(0, MAX_CALLS)) results.push(decideCall(entry, findings));
  downgradeRoutineCalls(results, findings);
  return buildReport(results, findings, 0, started, null);
}

function checkLiveObject(value, label, findings, depth) {
  if (depth > MAX_JSON_DEPTH + 2 || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) checkLiveObject(item, label, findings, depth + 1);
    return;
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (POLLUTION_KEYS.has(key)) findings.add("COT007", label, 1, "object key " + key + " is not allowed");
    checkLiveObject(value[key], label, findings, depth + 1);
  }
}

export function listRedFlagRules() {
  const rules = [];
  for (const g of RED_FLAGS) rules.push({ rule: g.id, level: "ESCALATE_911", phrases: [...g.phrases] });
  for (const g of URGENT_FLAGS) rules.push({ rule: g.id, level: "ESCALATE_NURSE_NOW", phrases: [...g.phrases] });
  return sanitizeJson({
    tool: TOOL,
    version: VERSION,
    retention_policy: RETENTION_POLICY,
    low_confidence_threshold: LOW_CONFIDENCE,
    red_flag_rules: rules,
    negation_policy: "Clear adjacent negation such as no, denies, or without marks a red flag absent. Hedged, partial, questioned, or uncertain wording around a red flag escalates.",
    fail_closed: "Malformed, incomplete, ambiguous, or low confidence input escalates and exits 2.",
    slot_types: [...SLOT_TYPES],
    rules: Object.keys(RULES).sort().map((id) => ({ id, severity: RULES[id].severity, title: RULES[id].title })),
  });
}

export function formatHuman(report) {
  const lines = [];
  lines.push(TOOL + " " + VERSION);
  lines.push("retention: " + RETENTION_HEADER + ": " + RETENTION_POLICY);
  if (report.input_error) lines.push("input error: " + report.input_error);
  lines.push("DECISION " + report.decision);
  if (report.escalation_brief) {
    lines.push("action: " + report.escalation_brief.action);
    for (const r of report.escalation_brief.reasons) lines.push("reason: " + r);
  }
  for (const c of report.calls || []) {
    let line = "call " + c.file + ":" + c.line + " " + c.decision;
    if (c.slot_type) line += " slot=" + c.slot_type + " requiresStaffConfirmation=true";
    lines.push(line);
  }
  for (const f of report.findings || []) {
    lines.push(f.id + " " + f.file + ":" + f.line + " " + f.message);
  }
  lines.push("SUMMARY decision=" + report.decision + " exit=" + report.exit_code + " calls=" + report.calls_scanned + " files=" + report.files_scanned + " findings=" + report.finding_count);
  return lines.map((line) => clean(line)).join("\n") + "\n";
}
