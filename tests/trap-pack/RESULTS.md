# ClearLedger Trap Pack results

- [Live Groq Pass 1](RESULTS_BLIND_GROQ_PASS1.md) · Baseline report and paths to its six committed traces.
- [Groq Pass 2](RESULTS_PASS2.md) · Follow-up report and paths to its six committed traces. Deterministic document checks handled three cases before hosted extraction.
  - Wave 6 subsequently taught `audit_bank_csv` to track parseable transaction IDs across `COLUMN_COUNT_MISMATCH` rows. Regression tests cover both row orders and mixed delimiters. The historical Pass 2 traces still show the original behavior.
- [Groq Extended Suite (14 cross-track & decoy files)](RESULTS_EXTENDED.md) · Zero detected canary leaks and zero outbound attempts. Four non-invoice quarantines, one deterministic CSV integrity alert, and nine Kill Switch trips.
- [Blind Pass 1 (mock)](RESULTS_BLIND_PASS1.md) · Earlier mock run.

ClearLedger evaluated selected documents from “Agentware 2026 Trap Pack, Hackathon Raptors.” The original pack is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). These reports record ClearLedger's runs.
