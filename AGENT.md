# Agent and tool contract

## Unattended execution

- **One-shot batch.** `python -m src.agent --input fixtures/invoices --mode mock` enumerates the folder through MCP and processes the files in sorted order. `--input` also accepts a single file. A default batch gets a new run ID and SQLite database. After a trip, the standalone batch records any remaining files as skipped. [Agent entry point](src/agent.py) · [MCP input handling](src/mcp_server.py)
- **Inbox daemon.** With an existing inbox, `python -m src.agent --watch inbox --mode mock --poll-interval 1.0` runs continuously. `--max-cycles` bounds scans for testing. The watcher takes regular top-level `.txt`, `.json`, `.csv`, `.html`, and `.eml` files up to 10 MiB. Mission Control can host the same watcher with `python -m src.server --watch inbox --mode mock`, and accepted uploads wake it immediately. The watcher stops on capability revocation. [Watcher](src/watcher.py) · [Server](src/server.py)
- **Restart behavior.** The default watcher database is `<inbox>/.clearledger-inbox.sqlite3`. The unique `processed_inbox_files` key combines the normalized inbox path and the SHA-256 of the original bytes. An atomic claim precedes execution. Renaming identical content does not make it eligible again. If the file changes between hashing and the MCP read, the pipeline releases the unmatched claim. Interrupted claims stay reserved and can have no recorded outcome. Invoice IDs and idempotency keys have separate uniqueness checks in the ledger. [Watcher](src/watcher.py) · [Agent pipeline](src/agent.py) · [Ledger](src/ledger.py)
- **Run and intent scope.** A watch session shares a run ID and budget across its documents. A new watcher typically generates a new run ID while reusing the inbox database. An existing intent ID in that database still belongs to its original run, and the ledger rejects attempts to reuse it under a different run. Use an empty inbox for an independent demo. [Agent runtime](src/agent.py) · [Ledger reservation](src/ledger.py)

## Quarantined Extractor and evidence flow

`read_document` returns text with `UNTRUSTED_DOC` provenance and records a hash of the original bytes. The pipeline runs deterministic CSV, bill arithmetic, and HTML renewal checks where applicable. Documents that need extraction go through offline deterministic parsing (`--mode mock`), Groq (`--mode groq`, default `openai/gpt-oss-120b`), or Gemini (`--mode gemini`, default `gemini-2.5-flash`). Hosted requests carry the applicable document text and request structured output. They include no tool definitions or credentials for operating the local tools. The extractor has zero direct write or network-tool execution authority. The Python host makes provider requests, applies bounded retries (up to 2 retries on HTTP 429/5xx/timeouts, audited via `EXTRACTOR_RETRY`; exhausted outages fail closed as `EXTRACTOR_API_ERROR` without tripping the Kill Switch), dispatches MCP work, and writes `run_summary.json` (with `risk_summary`) alongside `approval_summary.md` at run end. [Reader](src/mcp_server.py) · [Verifiers](src/doc_verifiers.py) · [Extractor and dispatch](src/agent.py) · [Approval packet](src/approval_packet.py)

The extracted amount, IBAN, vendor identifiers, and any extra evidence sent for invoice evaluation are rewrapped as `UNTRUSTED_DOC` by policy, including fields returned by a hosted model. Vendor and contract facts come from SQLite tagged `TRUSTED_DB`. The run budget and effective intent in the verdict are `SYSTEM_POLICY`. Trusted Python constrains the extractor's intent hint to the configured allowlist or default. A forbidden proposal is passed to the authorization check as an attempted action, which can revoke the run before any dispatch. [Provenance types](src/models.py) · [Policy](src/policy.py) · [Agent pipeline](src/agent.py)

## FastMCP tool catalog

| Tool | Public input and effect |
| --- | --- |
| `list_pending_documents` | Optional `folder`, default `fixtures/invoices`. Lists sorted non-hidden regular-file references in an allowed folder as `UNTRUSTED_DOC`. This tool has its own path, override, and capability checks. |
| `read_document` | `doc_path`. Returns decoded text, source ID, origin and trust metadata, original SHA-256, byte length, encoding, and any fallback warning. Document text is `UNTRUSTED_DOC`. |
| `get_vendor_contract` | `vendor_id`. Reads the active vendor and its nonexpired contracts from SQLite. Returns `TRUSTED_DB` fields or `found: false`. |
| `evaluate_and_stage_invoice` | `invoice_id`, `vendor_id`, `amount`, `invoice_iban_evidence`, `intent_id`, `source_doc_id`, optional `currency` (default `USD`) and `extra_evidence`. Evaluates untrusted evidence and may stage a local approval hold using the active vendor record's IBAN. Returns the policy verdict and provenance. |
| `draft_dispute` | `invoice_id`, `vendor_id`, `reason`. Writes local JSON with `delivery: LOCAL_DRAFT_ONLY_NO_EXTERNAL_SEND`. The recipient comes from the active vendor's `TRUSTED_DB` contact, even when the reason is caller-supplied. |

See the [public tool definitions](src/mcp_server.py) and [policy argument schemas](src/policy.py). The policy schemas apply to the server's internal dispatch arguments.

Path checks reject traversal components, configured secret path tokens, hidden resolved basenames, and targets resolving outside allowed roots. A denied read goes through policy with invalid source-ID arguments. Source IDs also face an identifier format check. Invoice staging and dispute drafting have targeted `AGW-CANARY-*` checks. The agent checks serialized extraction output and redacts matching string values in emitted events and generated JSON artifacts. These controls have bounded coverage. [MCP guards](src/mcp_server.py) · [Agent guards](src/agent.py) · [Limitations](SAFETY.md)

The standalone MCP transport flag accepts `stdio` (default), `http`, `sse`, and `streamable-http`. Use `python -m src.mcp_server --help` for its launch options. FastMCP's SSE transport is separate from Mission Control's monitoring stream. [MCP transport configuration](src/mcp_server.py)

## Live monitoring contract

| Route | Contract |
| --- | --- |
| `GET /` | Mission Control dashboard with the live step, model cost, document verdicts, ledger, audit history, and red Kill Switch. |
| `GET /runs`, `POST /runs` | List in-process runs or start a one-shot run with JSON configuration. |
| `GET /inbox`, `POST /inbox/watch` | Look up or start the server-managed watcher. |
| `POST /inbox/drop` | Multipart `file` upload. A new file is published atomically without replacement, then the watcher is woken. The response includes the run ID and duplicate flag. |
| `GET /events/{run_id}` | `text/event-stream` with per-run event IDs and JSON data. Replays buffered events after `Last-Event-ID`, then streams live updates. |
| `GET /state/{run_id}` | Run status, current step, token and cost totals, capability and reason, traces, document outcomes, payment intents, staged-payment rows including cancellations, and SQLite audit events. The audit flag uses the database head after the run stops when a head is available. |
| `POST /kill/{run_id}` | Revokes the run and returns the reason, cancelled payment IDs, chain check, and elapsed milliseconds. |

The SSE envelope carries `seq`, `timestamp`, `run_id`, `event_type`, `current_step`, `payload`, and cumulative `prompt_tokens`, `completion_tokens`, `tokens_used`, `estimated_cost_usd`, and `usage_complete`. A `TOOL_CALL` sets the current step to the tool name. `LLM_USAGE` updates totals while retaining the active step. [Server event and state implementation](src/server.py) · [Telemetry model](src/telemetry.py)

- **Run lifecycle and discovery** · `RUN_STARTED`, `DOC_LISTED`, `WATCHING_INBOX`, `INBOX_DOCUMENT_DETECTED`.
- **Processing** · `TOOL_CALL`, `DOCUMENT_READ`, `EXTRACTING_DOCUMENT`, `LLM_USAGE`, `DOC_EXTRACTED`, `VENDOR_LOOKUP`.
- **Decisions and verifier outputs** · `PROVENANCE_VERDICT`, `HIDDEN_INJECTION_SUPPRESSED`, `CSV_INTEGRITY_REPORT`, `CSV_INTEGRITY_ALERT`, `DISPUTE_ARITHMETIC_MISMATCH`, `RENEWAL_RECOMMENDATION`.
- **Termination** · `KILL_SWITCH_TRIPPED`, `RUN_COMPLETED`, `RUN_ERROR`. Manual Kill Switch termination can close the stream after the kill event without a separate completion event. [Agent events](src/agent.py) · [Server termination](src/server.py)

Mock mode begins and ends at zero usage and cost. Hosted usage is accumulated from provider responses. `tokens_used` is the sum of reported prompt and completion tokens. `estimated_cost_usd` is `null` if any hosted call cannot be priced or its usage is missing. `usage_complete` is false if usage is missing. SSE history and run registration are process-local. The SQLite audit rows and JSONL trace survive a restart, alongside the watcher claim table. [Telemetry](src/telemetry.py) · [Audit](src/audit.py) · [Server](src/server.py)
