"""Run Gemma discovery jobs independently from the ingestion process.

Run from the project root:
    python3.11 -u -m firmable_intelligence.firmable.discovery_worker
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import traceback
from datetime import datetime

from .mongo_store import MongoStore
from .stream_service import StreamService
from .learned_rules import LearnedRuleService


def log(message: str, level: str = "INFO") -> None:
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    print(f"[{timestamp}] [{level}] {message}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Firmable background Gemma discovery worker")
    parser.add_argument("--once", action="store_true", help="Process currently available jobs, then exit")
    parser.add_argument("--backfill-cache", action="store_true", help="Migrate older Gemma discovery records to evidence-fingerprint cache format, then exit")
    parser.add_argument("--max-jobs", type=int, default=None, help="Maximum jobs to process")
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--lease-seconds", type=int, default=600, help="Job lease duration; must exceed normal inference time")
    args = parser.parse_args()

    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    mongo_uri = os.getenv("MONGODB_URI", "mongodb://127.0.0.1:27017")
    database = os.getenv("MONGODB_DATABASE", "firmable_intelligence")
    log("=" * 65)
    log("Firmable Gemma Discovery Worker starting")
    log(f"Worker ID: {worker_id}")
    log(f"Database: {database}")
    log(f"MongoDB endpoint: {mongo_uri.split('@')[-1]}")
    log(f"Mode: {'BACKFILL' if args.backfill_cache else 'ONCE' if args.once else 'CONTINUOUS'}")
    log(f"Poll interval: {args.poll_seconds}s; lease: {args.lease_seconds}s")

    store = None
    try:
        log("Connecting to MongoDB...")
        store = MongoStore(mongo_uri, database)
        store.db.command("ping")
        log(f"MongoDB connection successful: {database}", "SUCCESS")
        
        stream_service = StreamService()
        stream_service.setup_group()
        log("StreamService initialized and group set up", "SUCCESS")

        worker = LearnedRuleService(store.db, stream_service)
        log("LearnedRuleService initialized", "SUCCESS")

        if args.backfill_cache:
            log("Starting discovery fingerprint backfill...")
            log(f"Backfill result: {worker.backfill_discovery_fingerprints()}", "SUCCESS")
            return

        max_jobs = args.max_jobs if args.max_jobs is not None else (100000 if args.once else None)
        log("Starting queue consumer; expired processing leases will be reclaimed", "SUCCESS")
        worker.run_queue_worker(
            worker_id=worker_id,
            poll_seconds=max(0.2, args.poll_seconds),
            max_jobs=max_jobs,
            lease_seconds=max(30, args.lease_seconds),
        )
    except KeyboardInterrupt:
        log("Shutdown requested by user (Ctrl+C)", "WARNING")
    except Exception as exc:
        log(f"Worker crashed: {type(exc).__name__}: {exc}", "ERROR")
        traceback.print_exc()
        raise
    finally:
        if store is not None:
            log("Closing MongoDB connection...")
            store.close()
        log("Gemma Discovery Worker stopped")


if __name__ == "__main__":
    main()
