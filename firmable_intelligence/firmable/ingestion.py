"""Chunked MongoDB ingestion orchestration.

Recovered from the project's Python 3.11 bytecode and matched to the
current MongoStore.ingest() interface.
"""
from __future__ import annotations

from itertools import islice
from pathlib import Path
from typing import Iterator
from datetime import datetime, timezone

from .normalizer import normalise_record
from .reader import read_records
from .resolver import resolve_entities


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _chunks(records: Iterator[dict], size: int) -> Iterator[list[dict]]:
    while True:
        chunk = list(islice(records, size))
        if not chunk:
            return
        yield chunk


def ingest_file_in_chunks(
    store,
    file_path: str | Path,
    session_id: str,
    source: str = "shodan",
    chunk_size: int = 20,
) -> dict:
    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")

    session = store.db.ingestion_sessions.find_one({"session_id": session_id})
    if not session:
        raise ValueError(f"Unknown ingestion session: {session_id}")

    store.db.ingestion_sessions.update_one(
        {"session_id": session_id},
        {"$set": {
            "status": "processing",
            "started_at": _utcnow(),
            "last_activity_at": _utcnow(),
        }},
    )

    chunk_index = 0
    raw_count = 0
    new_count = 0
    duplicate_count = 0
    failed_records = 0

    try:
        for raw_chunk in _chunks(read_records(file_path), chunk_size):
            chunk_index += 1
            raw_count += len(raw_chunk)

            valid_records = [record for record in raw_chunk if isinstance(record, dict)]
            failed_records += len(raw_chunk) - len(valid_records)

            observations_by_id = {}
            for record in valid_records:
                observation = normalise_record(record, source=source)
                observations_by_id[observation["observation_id"]] = observation

            observations = list(observations_by_id.values())
            resolution = resolve_entities(observations)

            summary = store.ingest(
                input_path=session.get("filename") or Path(file_path).name,
                source=source,
                observations=observations,
                resolution=resolution,
                session_id=session_id,
                chunk_index=chunk_index,
            )

            new_count += summary["new_observations"]
            duplicate_count += (
                summary["duplicate_observations"]
                + len(valid_records)
                - len(observations)
            )

            store.db.ingestion_sessions.update_one(
                {"session_id": session_id},
                {
                    "$inc": {
                        "records_processed": len(raw_chunk),
                        "new_observations": summary["new_observations"],
                        "duplicate_observations": (
                            summary["duplicate_observations"]
                            + len(valid_records)
                            - len(observations)
                        ),
                        "chunks_completed": 1,
                        "accounts_touched_total": summary["accounts_touched"],
                    },
                    "$set": {
                        "last_activity_at": _utcnow(),
                        "last_completed_chunk": chunk_index,
                    },
                },
            )

        account_values = store.db.session_observations.distinct(
            "account_ids", {"session_id": session_id}
        )
        flattened_accounts = sorted({
            value
            for item in account_values
            for value in (item if isinstance(item, list) else [item])
            if value
        })

        try:
            pending_discovery_jobs = store.db.llm_discovery_queue.count_documents({
                "session_id": session_id,
                "status": {"$in": ["pending", "processing"]},
            })
        except AttributeError:
            pending_discovery_jobs = 0

        store.db.ingestion_sessions.update_one(
            {"session_id": session_id},
            {"$set": {
                "status": "completed",
                "ingestion_status": "completed",
                "discovery_status": "pending" if pending_discovery_jobs else "completed",
                "completed_at": _utcnow(),
                "chunk_count": chunk_index,
                "records_received": raw_count,
                "new_observations": new_count,
                "duplicate_observations": duplicate_count,
                "invalid_records": failed_records,
                "account_count": len(flattened_accounts),
                "account_ids": flattened_accounts,
            }},
        )
    except Exception as exc:
        store.db.ingestion_sessions.update_one(
            {"session_id": session_id},
            {"$set": {
                "status": "failed",
                "failed_at": _utcnow(),
                "error": str(exc)[:2000],
                "chunk_count": chunk_index,
                "records_received": raw_count,
                "new_observations": new_count,
                "duplicate_observations": duplicate_count,
                "invalid_records": failed_records,
            }},
        )
        raise

    return store.db.ingestion_sessions.find_one(
        {"session_id": session_id}, {"_id": 0}
    )
