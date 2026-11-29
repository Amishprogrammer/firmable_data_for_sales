
import os
import time
import logging
import argparse
from pathlib import Path
from datetime import datetime, timezone

from pymongo import MongoClient

# Configuration
MONGO_URI = os.getenv(
    "MONGODB_URI",
    "mongodb://127.0.0.1:27017"
)
DATABASE = os.getenv(
    "MONGODB_DATABASE",
    "firmable_intelligence"
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
UPLOAD_DIR = Path(
    os.getenv(
        "UPLOAD_TEMP_DIR",
        str(PROJECT_ROOT / "var" / "uploads")
    )
).resolve()

POLL_INTERVAL = int(os.getenv("CLEANUP_POLL_INTERVAL", "15"))
BATCH_LIMIT = int(os.getenv("CLEANUP_BATCH_LIMIT", "100"))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger("upload-cleanup")


def is_safe_upload_path(file_path: str) -> bool:
    """Ensure the file belongs to our configured upload directory."""
    try:
        path = Path(file_path).resolve()
        return path.is_relative_to(UPLOAD_DIR)
    except (OSError, ValueError):
        return False


def cleanup_completed_sessions(collection, dry_run=False):
    """
    Sequentially find completed ingestion sessions and delete
    their corresponding uploaded files.
    """

    query = {
        "status": "completed",
        "upload_path": {"$exists": True, "$nin": [None, ""]},
        "file_deleted_at": {"$exists": False},
    }

    sessions = collection.find(query).sort(
        "created_at", 1
    ).limit(BATCH_LIMIT)

    deleted_count = 0
    skipped_count = 0

    for session in sessions:
        session_id = session.get("session_id")
        file_path = session.get("upload_path")

        if not session_id or not file_path:
            skipped_count += 1
            continue

        if not is_safe_upload_path(file_path):
            logger.error(
                "Skipping unsafe path | session=%s | path=%s",
                session_id,
                file_path
            )
            skipped_count += 1
            continue

        path = Path(file_path).resolve()

        if dry_run:
            logger.info(
                "[DRY RUN] Would delete | session=%s | file=%s",
                session_id,
                path
            )
            continue

        try:
            if path.exists():
                path.unlink()
                logger.info(
                    "Deleted uploaded file | session=%s | file=%s",
                    session_id,
                    path
                )
            else:
                logger.warning(
                    "File already missing | session=%s | file=%s",
                    session_id,
                    path
                )

            # Mark cleanup complete only after deletion succeeds
            # or the file is confirmed missing.
            result = collection.update_one(
                {
                    "session_id": session_id,
                    "status": "completed",
                    "file_deleted_at": {"$exists": False},
                },
                {
                    "$set": {
                        "file_deleted_at": datetime.now(
                            timezone.utc
                        ).isoformat(),
                        "file_cleanup_status": "deleted",
                    }
                }
            )

            if result.modified_count:
                deleted_count += 1

        except OSError:
            logger.exception(
                "Could not delete upload | session=%s | file=%s",
                session_id,
                path
            )

    return deleted_count, skipped_count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run cleanup once and exit"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show files that would be deleted without deleting them"
    )
    args = parser.parse_args()

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

    client = MongoClient(
        MONGO_URI,
        serverSelectionTimeoutMS=5000
    )

    try:
        client.admin.command("ping")
        logger.info("Connected to MongoDB")
        logger.info("Monitoring upload directory: %s", UPLOAD_DIR)

        collection = client[DATABASE]["ingestion_sessions"]

        while True:
            try:
                deleted, skipped = cleanup_completed_sessions(
                    collection,
                    dry_run=args.dry_run
                )

                if deleted or skipped:
                    logger.info(
                        "Cleanup cycle finished | deleted=%s | skipped=%s",
                        deleted,
                        skipped
                    )

                if args.once:
                    break

                time.sleep(POLL_INTERVAL)

            except KeyboardInterrupt:
                logger.info("Cleanup worker stopped")
                break

            except Exception:
                logger.exception("Cleanup cycle failed")
                if args.once:
                    raise
                time.sleep(POLL_INTERVAL)

    finally:
        client.close()


if __name__ == "__main__":
    main()
