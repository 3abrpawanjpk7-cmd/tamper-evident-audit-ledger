# Tamper-Evident Audit Ledger

Persistent Python audit logging system with SHA-256 hash chaining, SQLite persistence, ECS-compliant JSONL SIEM export, and CLI chain verification.

## Architecture
- `TamperEvidentLedger` — Append-only event stream with `prev_hash` / `event_hash` chaining and checkpoints
- `SqliteLedgerStore` — SQLite storage with `save_event()` and `load_events()`
- `SiemExporter` — Batched JSONL export formatted for SIEM ingestion

## Project Structure
- `audit_log.py` — Core ledger, SQLite store, and SIEM exporter
- `verify_cli.py` — CLI verifier for SQLite hash chains and JSONL inspection
- `audit_ledger.db` — SQLite database storing stream events
- `siem_export.jsonl` — Exported SIEM JSONL records

## Usage
Verify a stream from the command line:

```bash
python verify_cli.py --db audit_ledger.db --stream auth-stream-1 --jsonl siem_export.jsonl

