# corti-overflow-triage

Clinical Overflow Phone Triage Engine. A small command line tool, a local stdio MCP server, and a static demo page that read inbound clinic overflow call transcripts or Corti streaming turn logs and decide whether the call is routine or must go to a human.

The tool runs offline. It never calls Corti, never books an appointment, and never changes a clinical record. Every result carries the `X-Corti-Retention-Policy: none` default.

## What it decides

* `ESCALATE_911`: an emergency red flag is present, such as chest pain, shortness of breath, stroke signs, severe bleeding, suicidal ideation, anaphylaxis, or altered mental status. Also used when the wording around an emergency red flag is unclear.
* `ESCALATE_NURSE_NOW`: an urgent symptom, low overall speech recognition confidence, or any malformed, incomplete, corrupt, or unsafe input.
* `ROUTE_ROUTINE`: only when red flags are cleanly absent, confidence is not low, the input is valid, and the reason matches a slot type: `same_day_sick`, `medication_refill`, `follow_up`, `preventive_wellness`, or `lab_review`.

Escalation and fail closed results exit with code 2, so an automated router never books an emergency. Routine results exit with code 0 and include a de-identified FHIR R4 `Bundle` with a `Patient`, a planned virtual `Encounter`, an unconfirmed `Condition`, and a preliminary `Observation`. The packet is marked `requiresStaffConfirmation: true`.

Clear nearby negation, such as "no chest pain" or "denies shortness of breath", counts the red flag as absent. Hedged, partial, or questioned wording, such as "maybe not chest pain", "not sure if I passed out", or "chest pain?", escalates. A red flag mentioned in low confidence speech recognition text escalates even when it is negated.

## Supported input shapes

* A saved call: `{"transcript": "..."}` with optional `confidence`, `startedAt`, and `retentionPolicy`.
* Turn logs: `{"turns": [...]}`, `{"segments": [...]}`, or `{"messages": [...]}`.
* Corti Streams messages: `{"type": "transcript", "data": [...]}` with `transcript`, `delimiterBefore`, `time`, `final`, `speakerId`, and `participant.channel`, plus `facts` messages.
* Corti assistant events: `{"event": "recording.transcriptReceived", "payload": {...}}`.
* FHIR R4 Bundles, including a Corti FHIR Extraction response with a `bundle` wrapper.
* JSONL files. A JSONL file made only of stream events is treated as one streaming call. Otherwise each line is one call.
* A directory of JSON or JSONL files.

## Usage

```bash
node bin/corti-overflow-triage.mjs fixtures/routine_follow_up.json
node bin/corti-overflow-triage.mjs fixtures/emergency_chest_pain.json --json
node bin/corti-overflow-triage.mjs fixtures/
node bin/corti-overflow-triage.mjs --list-rules
```

Exit codes: `0` routine, `2` escalation or fail closed block, `1` usage error.

Paths must stay inside the working directory. Symlinks, hard links, FIFOs, parent path segments, and unreadable files fail closed.

## Local stdio MCP server

```bash
node bin/corti-overflow-triage-mcp.mjs
```

Tools:

* `triage_overflow_call`: takes exactly one of `path` or `document`, and returns the same decision as the command line.
* `list_red_flag_rules`: lists red flag rules, the negation policy, slot types, and validation rules.

## Demo

Open `demo/index.html` in a browser. It is one static file with no backend, no network calls, and no external assets. It uses synthetic de-identified transcripts for an emergency red flag, negation ambiguity, and a routine follow up.

## Safety limits

* 2 MB cap for one file, 512 KB cap for each file in a directory scan, 200 files per directory scan.
* 64 level JSON nesting cap and a 20000 character string cap.
* JSON `null`, empty documents, duplicate keys, wrong types, prototype pollution keys, impossible calendar dates, and control or bidirectional characters fail closed.
* More than one call list, a call list that is not an array, and an object that is both a wrapper and a call fail closed.
* Phone numbers, emails, record numbers, names, and secret shaped values are redacted from output.

## Test

```bash
npm test
```

## License

MIT. See [LICENSE](./LICENSE).
