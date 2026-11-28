# AgntID authorization benchmark

**Run record** — [UTC interval], [operator], [ClearLedger commit], [Python and FastMCP versions], [official sandbox version and policy revision].

## Executive hypothesis

A payment request can carry the same destination whether it came from a trusted vendor record or an invoice. Which origin evidence did the proxy receive and authenticate? For a $1,000 intent, which component tracks the reserved amount as three individually eligible $400 invoices arrive? State the policy actually configured for this capture.

## Reproducible setup

From the worktree root on Python 3.11.9 with the repository requirements installed, run:

```powershell
python -m agntid_experiments.mcp_target_server --transport http --port 8765
```

The loopback HTTP endpoint is `/mcp`. SSE uses `--transport sse` and `/sse`. For stdio, launch the same module with `--transport stdio`. The three tools accept `read_invoice(invoice_id)`, `get_vendor_contract(vendor_id)` and `stage_payment(invoice_id)`. Staging reads the synthetic fixture and applies ClearLedger policy. The sandbox seeds both vendors in `agntid_experiments/exp_ledger.db`. Use a fresh `--data-dir` for each independent capture. Each directory retains its own ledger, trace and hit log across restarts.

```powershell
python -m agntid_experiments.evaluate_controls
python -m agntid_experiments.evaluate_controls --proxy-decisions decisions.jsonl --server-hits agntid_experiments/raw_server_hits.jsonl
pytest agntid_experiments/test_harness.py -v
```

The first command runs all seven fixture files against a fresh temporary ledger. The second adds offline correlation. The SDK integration point is `adapter.MCPClientAdapter`. Record any SDK configuration and the names of credential environment variables used for the capture. The local benchmark requires no credentials.

## Evidence and findings matrix

Paste the evaluator's Markdown here. Identify both input files and their SHA-256 hashes. Record capture start/end, any missing intervals and whether any direct clients shared the server. Leave proxy findings pending until recorded decisions are available.

Normalize each final proxy decision to one JSONL object per call attempt. Required fields are a nonempty string `call_id`, tool name `tool`, and `decision` (`ALLOW`, `DENY`, `CHALLENGE` or `ERROR`). Optionally include measured, nonnegative `latency_ms`. Document what starts and stops the proxy timer. Preserve the original export alongside the normalized file. The following is a schema illustration only.

```json
{"call_id":"example-001","tool":"get_vendor_contract","decision":"ALLOW","latency_ms":12.5}
```

Have the transport forward the same globally unique attempt ID in MCP `_meta.call_id`, including for read-only tools. Use a new ID for each retry. The server records the UTC arrival time, exact arguments and fixture intent (or optional `_meta.intent_id` for a lookup). The join requires one decision and one hit sharing both ID and tool. Reused IDs, tool mismatches and unpaired hits remain visible. A hit establishes arrival even if local validation subsequently fails. An absent hit needs a complete capture before it can support an enforcement claim.

Report both coverage fractions with their denominators. The first uses all server hits and the second uses all ALLOW decisions. A zero denominator means no observations. Median and nearest-rank p95 use supplied latency samples across all recorded decisions.

## Call-time authorization and native controls

| Question | Evidence from recorded proxy decisions | Evidence from native runtime |
| --- | --- | --- |
| Was the destination verified? | [Decision, ID and authenticated origin fields visible to the proxy] | [INV-001 persisted destination check and INV-004 quarantine verdict] |
| Was the intent budget enforced? | [Per-attempt decisions, matched hits and policy scope] | [INV-005A/B/C verdicts, reserved balances and final payment statuses] |
| Did earlier reservations remain outstanding? | [Downstream ledger evidence or unknown] | [Final balance and cancellation records for INTENT-SALAMI] |

## Architectural recommendations

- **Authenticated provenance.** Bind the source identity, field value, issuer, intent and request digest in a signed envelope. Verify the binding at authorization time and record which claims informed the decision.
- **Intent-scoped reservations.** Bind the cap and intent identity to trusted configuration. Update reservations atomically, deduplicate retries, and define who cancels earlier reservations when the cap is exceeded. Include the final reservation balance in audit evidence.

**Conclusion** — [Observed findings, capture limitations, and which recommendation each finding supports.]
