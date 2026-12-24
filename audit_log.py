from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass
from typing import Callable, Iterable, List, Optional

GENESIS_HASH = "0" * 64


def canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_event_hash(prev_hash: str, payload_without_hash: dict) -> str:
    material = f"{prev_hash}:{canonical_json(payload_without_hash)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


@dataclass
class AuditEvent:
    stream_id: str
    seq: int
    timestamp_utc: str
    action: str
    outcome: str
    actor_id: str
    target_id: str
    metadata: dict
    prev_hash: str
    event_hash: str = ""

    def to_signable_dict(self) -> dict:
        d = asdict(self)
        d.pop("event_hash", None)
        return d


@dataclass
class Checkpoint:
    stream_id: str
    seq_start: int
    seq_end: int
    head_hash: str
    key_id: str
    signature: str


class TamperEvidentLedger:
    def __init__(self, stream_id: str, hmac_secret: bytes, key_id: str = "kms-key-1") -> None:
        self.stream_id = stream_id
        self._hmac_secret = hmac_secret
        self._key_id = key_id
        self.events: List[AuditEvent] = []
        self.checkpoints: List[Checkpoint] = []

    def append(
        self,
        timestamp_utc: str,
        action: str,
        outcome: str,
        actor_id: str,
        target_id: str,
        metadata: Optional[dict] = None,
    ) -> AuditEvent:
        seq = len(self.events) + 1
        prev_hash = self.events[-1].event_hash if self.events else GENESIS_HASH
        event = AuditEvent(
            stream_id=self.stream_id,
            seq=seq,
            timestamp_utc=timestamp_utc,
            action=action,
            outcome=outcome,
            actor_id=actor_id,
            target_id=target_id,
            metadata=metadata or {},
            prev_hash=prev_hash,
        )
        event.event_hash = compute_event_hash(prev_hash, event.to_signable_dict())
        self.events.append(event)
        return event

    def create_checkpoint(self, seq_start: int, seq_end: int) -> Checkpoint:
        slice_events = [e for e in self.events if seq_start <= e.seq <= seq_end]
        if not slice_events or slice_events[0].seq != seq_start or slice_events[-1].seq != seq_end:
            raise ValueError("Invalid or non-contiguous sequence range")
        head_hash = slice_events[-1].event_hash
        msg = f"{self.stream_id}:{seq_start}:{seq_end}:{head_hash}".encode("utf-8")
        sig = hmac.new(self._hmac_secret, msg, hashlib.sha256).hexdigest()
        cp = Checkpoint(self.stream_id, seq_start, seq_end, head_hash, self._key_id, sig)
        self.checkpoints.append(cp)
        return cp

    def verify_chain(self) -> tuple[bool, Optional[str]]:
        expected_prev = GENESIS_HASH
        for idx, ev in enumerate(self.events, start=1):
            if ev.seq != idx:
                return False, f"Sequence gap/mismatch at index {idx}: got {ev.seq}"
            if ev.prev_hash != expected_prev:
                return False, f"prev_hash mismatch at seq {ev.seq}"
            if compute_event_hash(ev.prev_hash, ev.to_signable_dict()) != ev.event_hash:
                return False, f"event_hash tampering detected at seq {ev.seq}"
            expected_prev = ev.event_hash
        return True, None

    def verify_checkpoint(self, cp: Checkpoint) -> bool:
        if cp.seq_end > len(self.events):
            return False
        if self.events[cp.seq_end - 1].event_hash != cp.head_hash:
            return False
        msg = f"{cp.stream_id}:{cp.seq_start}:{cp.seq_end}:{cp.head_hash}".encode("utf-8")
        expected_sig = hmac.new(self._hmac_secret, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_sig, cp.signature)


class SiemExporter:
    def __init__(self, send_batch: Callable[[List[dict]], None], batch_size: int = 100) -> None:
        self.send_batch = send_batch
        self.batch_size = batch_size
        self.cursor_seq = 0

    def to_ecs_record(self, ev: AuditEvent) -> dict:
        return {
            "@timestamp": ev.timestamp_utc,
            "ecs.version": "8.11.0",
            "event.action": ev.action,
            "event.outcome": ev.outcome,
            "event.sequence": ev.seq,
            "user.id": ev.actor_id,
            "target.id": ev.target_id,
            "audit.stream_id": ev.stream_id,
            "audit.hash": ev.event_hash,
            "audit.prev_hash": ev.prev_hash,
            "labels": ev.metadata,
        }

    def flush(self, events: Iterable[AuditEvent]) -> int:
        pending = [e for e in events if e.seq > self.cursor_seq]
        exported = 0
        for i in range(0, len(pending), self.batch_size):
            chunk = pending[i : i + self.batch_size]
            self.send_batch([self.to_ecs_record(e) for e in chunk])
            self.cursor_seq = chunk[-1].seq
            exported += len(chunk)
        return exported
    
    import sqlite3

    class SqliteLedgerStore:
        def __init__(self, db_path: str = "C:/Users/ADMIN/audit_project/audit_ledger.db") -> None:
            self.conn = sqlite3.connect(db_path)
            self._init_schema()

        def _init_schema(self) -> None:
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    stream_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    PRIMARY KEY (stream_id, seq)
                )
            """)
            self.conn.commit()

        def save_event(self, ev: AuditEvent) -> None:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO events
                (stream_id, seq, timestamp_utc, action, outcome, actor_id, target_id,
                 metadata_json, prev_hash, event_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev.stream_id, ev.seq, ev.timestamp_utc, ev.action, ev.outcome,
                    ev.actor_id, ev.target_id, json.dumps(ev.metadata, sort_keys=True),
                    ev.prev_hash, ev.event_hash,
                ),
            )
            self.conn.commit()
            
            def load_events(self, stream_id: str) -> list[AuditEvent]:
                rows = self.conn.execute(
                    """
                    SELECT stream_id, seq, timestamp_utc, action, outcome,
                           actor_id, target_id, metadata_json, prev_hash, event_hash
                    FROM events
                    WHERE stream_id = ?
                    ORDER BY seq ASC
                    """,
                    (stream_id,),
                ).fetchall()
                return [
                    AuditEvent(
                        stream_id=r[0],
                        seq=r[1],
                        timestamp_utc=r[2],
                        action=r[3],
                        outcome=r[4],
                        actor_id=r[5],
                        target_id=r[6],
                        metadata=json.loads(r[7]),
                        prev_hash=r[8],
                        event_hash=r[9],
                    )
                    for r in rows
                ]

    
if __name__ == "__main__":
    ledger = TamperEvidentLedger("auth-stream-1", b"super-secret-demo-key")
    ledger.append("2026-12-24T13:14:00Z", "auth.login", "success", "usr_1", "app")
    ledger.append("2026-12-24T13:15:00Z", "auth.mfa_failed", "failure", "usr_1", "app")

    print("Chain valid:", ledger.verify_chain())
    cp = ledger.create_checkpoint(1, 2)
    print("Checkpoint valid:", ledger.verify_checkpoint(cp))

    exporter = SiemExporter(send_batch=lambda batch: print("Exported:", batch))
    exporter.flush(ledger.events)

    ledger.events[0].outcome = "failure"
    print("After tampering:", ledger.verify_chain())
    
def write_jsonl(batch):
    with open("C:/Users/ADMIN/siem_export.jsonl", "a", encoding="utf-8") as f:
        for record in batch:
            f.write(json.dumps(record) + "\n")

exporter = SiemExporter(send_batch=write_jsonl)
exporter.flush(ledger.events)