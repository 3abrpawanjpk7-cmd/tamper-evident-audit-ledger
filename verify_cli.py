
import argparse
import hashlib
import json
import sqlite3
from pathlib import Path


def verify_db_chain(db_path: Path, stream_id: str) -> tuple[bool, str]:
    conn = sqlite3.connect(str(db_path))
    rows = conn.execute(
        """
        SELECT seq, timestamp_utc, action, outcome, actor_id, target_id,
               metadata_json, prev_hash, event_hash
        FROM events
        WHERE stream_id = ?
        ORDER BY seq ASC
        """,
        (stream_id,),
    ).fetchall()
    conn.close()

    if not rows:
        return False, f"No events found for stream '{stream_id}'"

    expected_prev = "0" * 64
    for seq, ts, action, outcome, actor, target, meta_json, prev_hash, event_hash in rows:
        if prev_hash != expected_prev:
            return False, f"prev_hash mismatch at seq {seq}"

        payload = json.dumps(
            {
                "stream_id": stream_id,
                "seq": seq,
                "timestamp_utc": ts,
                "action": action,
                "outcome": outcome,
                "actor_id": actor,
                "target_id": target,
                "metadata": json.loads(meta_json),
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        computed = hashlib.sha256(payload).hexdigest()
        if computed != event_hash:
            return False, f"event_hash mismatch at seq {seq}"

        expected_prev = event_hash

    return True, f"OK ({len(rows)} events verified)"


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify SQLite audit ledger chain.")
    parser.add_argument(
        "--db",
        default="C:/Users/ADMIN/audit_project/audit_ledger.db",
        help="Path to SQLite ledger DB",
    )
    parser.add_argument("--stream", default="auth-stream-1", help="Stream ID to verify")
    parser.add_argument(
        "--jsonl",
        default="C:/Users/ADMIN/audit_project/siem_export.jsonl",
        help="Optional SIEM JSONL file to inspect",
    )
    args = parser.parse_args()

    ok, msg = verify_db_chain(Path(args.db), args.stream)
    print(f"DB Chain [{args.stream}]: {ok} — {msg}")

    jsonl_path = Path(args.jsonl)
    if jsonl_path.exists():
        lines = jsonl_path.read_text(encoding="utf-8").splitlines()
        print(f"SIEM JSONL: {len(lines)} lines")

    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()

