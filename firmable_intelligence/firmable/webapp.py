from __future__ import annotations
import json

import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, UploadFile, File, Form
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from .prospecting import build_prospect_row
from .stream_service import StreamService

MONGO_URI = os.getenv("MONGODB_URI", "mongodb://127.0.0.1:27017")
MONGO_DATABASE = os.getenv("MONGODB_DATABASE", "firmable_intelligence")
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", "0"))
BATCH_SIZE = 20
UPLOAD_CHUNK_BYTES = int(os.getenv("UPLOAD_CHUNK_BYTES", str(8 * 1024 * 1024)))
PROJECT_ROOT = Path(__file__).resolve().parents[2]
UPLOAD_DIR = Path(os.getenv("UPLOAD_TEMP_DIR", str(PROJECT_ROOT / "var" / "uploads")))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Firmable Sales Intelligence", version="0.1.0")

stream_service = StreamService()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _store():
    from .mongo_store import MongoStore
    try:
        return MongoStore(MONGO_URI, MONGO_DATABASE)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"MongoDB unavailable: {exc}") from exc


def _json_session(doc: dict) -> dict:
    doc = dict(doc)
    doc.pop("_id", None)
    return doc


def _session_prospects(store: MongoStore, session_id: str) -> list[dict]:
    links = list(store.db.session_observations.find(
        {"session_id": session_id},
        {"_id": 0, "account_ids": 1, "observation_id": 1, "asset_id": 1},
    ))
    observation_ids_by_account: dict[str, set[str]] = {}
    assets_by_account: dict[str, set[str]] = {}
    for link in links:
        for account_id in link.get("account_ids") or []:
            observation_ids_by_account.setdefault(account_id, set()).add(link["observation_id"])
            if link.get("asset_id"):
                assets_by_account.setdefault(account_id, set()).add(link["asset_id"])

    rows = []
    for account_id, observation_ids in observation_ids_by_account.items():
        account = store.db.accounts.find_one({"account_id": account_id}, {"_id": 0})
        if not account:
            continue
        ids = sorted(observation_ids)
        session_observations = list(store.db.observations.find(
            {"observation_id": {"$in": ids}}, {"_id": 0, "asset": 1, "observed_at": 1}
        ))
        findings = list(store.db.insights.find(
            {"account_id": account_id, "observation_id": {"$in": ids}}, {"_id": 0, "type": 1, "severity": 1}
        ))
        technology_count = store.db.technology_fingerprints.count_documents(
            {"account_ids": account_id, "evidence.observation_id": {"$in": ids}}
        )
        context = store.db.account_contexts.find_one({"account_id": account_id}, {"_id": 0}) or {}
        context = dict(context)
        context["infrastructure"] = dict(context.get("infrastructure") or {})
        context["infrastructure"]["unique_assets"] = len(assets_by_account.get(account_id, set()))
        findings_by_type: dict[str, int] = {}
        for finding in findings:
            kind = finding.get("type") or "unknown"
            findings_by_type[kind] = findings_by_type.get(kind, 0) + 1
        findings_by_severity: dict[str, int] = {}

        for finding in findings:
            severity = (finding.get("severity") or "").strip().lower()
            if severity:
                findings_by_severity[severity] = (
                    findings_by_severity.get(severity, 0) + 1
                )
                context["security_posture"] = {
            "insight_count": len(findings),
            "findings_by_severity": findings_by_severity,
            "assessment_status": (
                "findings_detected" if findings else "no_findings_detected"
            ),
            "critical_cve_associations": sum(
                1 for f in findings
                if f.get("type") == "cve_association"
                and (f.get("severity") or "").lower() == "critical"
            ),
            "high_cve_associations": sum(
                1 for f in findings
                if f.get("type") == "cve_association"
                and (f.get("severity") or "").lower() == "high"
            ),
            "remote_access_observations": findings_by_type.get(
                "internet_facing_remote_access", 0
            ),
            "potential_database_exposures": findings_by_type.get(
                "potential_exposed_database", 0
            ),
            "findings_by_type": findings_by_type,
        }
        timestamps = [item.get("observed_at") for item in session_observations if item.get("observed_at")]
        context["data_quality"] = {"last_observed": max(timestamps) if timestamps else None}
        account = dict(account)
        account["asset_ids"] = sorted(assets_by_account.get(account_id, set()))
        session_domains = {
            domain
            for item in session_observations
            for domain in ((item.get("asset") or {}).get("all_domains") or [])
            if domain
        }
        account["domains"] = sorted(session_domains) or account.get("domains", [])
        row = build_prospect_row(account, context, len(findings), technology_count)
        row["session_observation_count"] = len(ids)
        rows.append(row)
    return sorted(rows, key=lambda row: (row["signal_score"], row["asset_count"]), reverse=True)


def _run_upload(path: str, session_id: str, source: str) -> None:
    from .ingestion import ingest_file_in_chunks

    store = None
    try:
        from .mongo_store import MongoStore
        store = MongoStore(MONGO_URI, MONGO_DATABASE)
        ingest_file_in_chunks(store, path, session_id, source=source, chunk_size=BATCH_SIZE)
    except Exception as exc:
        if store:
            store.db.ingestion_sessions.update_one(
                {"session_id": session_id},
                {"$set": {"status": "failed", "error": str(exc)[:2000], "failed_at": _now()}},
            )
    finally:
        if store:
            store.close()
        try:
            Path(path).unlink(missing_ok=True)
        except OSError:
            pass


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(_HTML)

@app.get("/api/stream/observations")
async def stream_observations():
    """SSE endpoint to stream new observations from the Redis stream."""
    async def event_generator():
        while True:
            # block_ms is enough for high frequency but not so high to block for long.
            # Note: consume_messages is synchronous. In a production app, 
            # we'd run this in a separate thread or use an async Redis client.
            # For now, we'll accept the small blocking period.
            results = stream_service.consume_messages(count=1, block_ms=2000)
            for stream_name, messages in results:
                for message_id, data_dict in messages:
                    yield f"data: {json.dumps(data_dict)}\n\n"
                    # acknowledge the message
                    stream_service.acknowledge(message_id)
    
    return StreamingResponse(event_generator(), media_type="text/event-stream")

 
@app.post("/api/uploads/init")
async def init_chunked_upload(payload: dict):
    """Create one upload session before the browser starts sending file chunks."""
    filename = Path(str(payload.get("filename") or "upload.json")).name
    suffix = Path(filename).suffix.lower()
    if suffix not in {".json", ".jsonl", ".ndjson"}:
        raise HTTPException(status_code=400, detail="Upload a .json, .jsonl or .ndjson file")
    try:
        file_size = int(payload.get("file_size", -1))
    except (TypeError, ValueError):
        file_size = -1
    if file_size < 0:
        raise HTTPException(status_code=400, detail="file_size must be a non-negative integer")
    if MAX_UPLOAD_BYTES > 0 and file_size > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"File exceeds configured {MAX_UPLOAD_BYTES} byte limit")
    source = str(payload.get("source") or "shodan").strip() or "shodan"
    session_id = str(uuid.uuid4())
    total_chunks = (file_size + UPLOAD_CHUNK_BYTES - 1) // UPLOAD_CHUNK_BYTES
    temp_path = UPLOAD_DIR / f"{session_id}{suffix}"
    temp_path.touch()
    store = _store()
    try:
        store.db.ingestion_sessions.insert_one({
            "session_id": session_id,
            "filename": filename,
            "source": source,
            "file_size_bytes": file_size,
            "batch_size": BATCH_SIZE,
            "upload_chunk_bytes": UPLOAD_CHUNK_BYTES,
            "upload_chunks_total": total_chunks,
            "upload_chunks_received": 0,
            "upload_bytes_received": 0,
            "upload_path": str(temp_path),
            "status": "uploading",
            "created_at": _now(),
            "records_processed": 0,
            "new_observations": 0,
            "duplicate_observations": 0,
            "chunks_completed": 0,
            "account_count": 0,
        })
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise
    finally:
        store.close()
    return {
        "session_id": session_id,
        "status": "uploading",
        "filename": filename,
        "chunk_size_bytes": UPLOAD_CHUNK_BYTES,
        "total_chunks": total_chunks,
        "batch_size": BATCH_SIZE,
    }


@app.put("/api/uploads/{session_id}/chunks/{chunk_index}")
async def receive_upload_chunk(session_id: str, chunk_index: int, file: UploadFile = File(...)):
    """Append one ordered chunk. Chunks are sent sequentially by the browser."""
    store = _store()
    try:
        session = store.db.ingestion_sessions.find_one({"session_id": session_id})
        if not session:
            raise HTTPException(status_code=404, detail="Upload session not found")
        if session.get("status") != "uploading":
            raise HTTPException(status_code=409, detail=f"Upload is not accepting chunks (status={session.get('status')})")
        expected = int(session.get("upload_chunks_received", 0))
        if chunk_index != expected:
            raise HTTPException(status_code=409, detail=f"Expected chunk {expected}, received {chunk_index}")
        temp_path = Path(session["upload_path"])
        received = 0
        prior_bytes = int(session.get("upload_bytes_received", 0))
        try:
            with temp_path.open("ab") as out:
                while True:
                    block = await file.read(1024 * 1024)
                    if not block:
                        break
                    received += len(block)
                    if received > int(session["upload_chunk_bytes"]):
                        raise HTTPException(status_code=413, detail="Chunk exceeds configured chunk size")
                    out.write(block)
        except Exception:
            with temp_path.open("r+b") as out:
                out.truncate(prior_bytes)
            raise
        expected_chunk_size = min(
            int(session["upload_chunk_bytes"]),
            int(session["file_size_bytes"]) - int(session.get("upload_bytes_received", 0)),
        )
        if received != expected_chunk_size:
            # Roll back this chunk so a retry can safely resend the same index.
            with temp_path.open("r+b") as out:
                out.truncate(prior_bytes)
            raise HTTPException(status_code=400, detail=f"Chunk size mismatch: expected {expected_chunk_size}, received {received}")
        store.db.ingestion_sessions.update_one(
            {"session_id": session_id, "upload_chunks_received": expected},
            {"$inc": {"upload_chunks_received": 1, "upload_bytes_received": received}, "$set": {"last_upload_at": _now()}},
        )
        return {"session_id": session_id, "chunk_index": chunk_index, "chunks_received": expected + 1, "total_chunks": session["upload_chunks_total"], "bytes_received": int(session.get("upload_bytes_received", 0)) + received}
    finally:
        await file.close()
        store.close()


@app.post("/api/uploads/{session_id}/abort")
def abort_chunked_upload(session_id: str):
    """Mark an incomplete browser upload failed and remove its temporary file."""
    store = _store()
    try:
        session = store.db.ingestion_sessions.find_one({"session_id": session_id})
        if not session:
            raise HTTPException(status_code=404, detail="Upload session not found")
        if session.get("status") != "uploading":
            raise HTTPException(status_code=409, detail="Only an active upload can be aborted")
        store.db.ingestion_sessions.update_one(
            {"session_id": session_id},
            {"$set": {"status": "failed", "error": "Upload interrupted by client", "failed_at": _now()}},
        )
        Path(session.get("upload_path", "")).unlink(missing_ok=True)
        return {"session_id": session_id, "status": "failed"}
    finally:
        store.close()


@app.post("/api/uploads/{session_id}/complete")
def complete_chunked_upload(session_id: str):
    store = _store()
    try:
        session = store.db.ingestion_sessions.find_one({"session_id": session_id})
        if not session:
            raise HTTPException(status_code=404, detail="Upload session not found")
        if session.get("status") != "uploading":
            raise HTTPException(status_code=409, detail=f"Upload cannot be completed (status={session.get('status')})")
        if int(session.get("upload_chunks_received", 0)) != int(session.get("upload_chunks_total", 0)):
            raise HTTPException(status_code=409, detail="Upload is incomplete; not all chunks have arrived")
        if int(session.get("upload_bytes_received", 0)) != int(session.get("file_size_bytes", 0)):
            raise HTTPException(status_code=409, detail="Uploaded byte count does not match original file size")
        path = str(session["upload_path"])
        store.db.ingestion_sessions.update_one(
            {"session_id": session_id},
            {"$set": {"status": "queued", "upload_completed_at": _now()}},
        )
        return {"session_id": session_id, "status": "queued", "filename": session.get("filename"), "batch_size": BATCH_SIZE}
    finally:
        store.close()


@app.post("/api/uploads")
async def upload_json(
    file: UploadFile = File(...),
    source: str = Form("shodan"),
):
    filename = Path(file.filename or "upload.json").name
    suffix = Path(filename).suffix.lower()
    if suffix not in {".json", ".jsonl", ".ndjson"}:
        raise HTTPException(status_code=400, detail="Upload a .json, .jsonl or .ndjson file")

    session_id = str(uuid.uuid4())
    temp = tempfile.NamedTemporaryFile(prefix=f"firmable-{session_id}-", suffix=suffix, delete=False)
    temp_path = temp.name
    total_bytes = 0
    try:
        with temp:
            while True:
                block = await file.read(1024 * 1024)
                if not block:
                    break
                total_bytes += len(block)
                if MAX_UPLOAD_BYTES > 0 and total_bytes > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail=f"File exceeds configured {MAX_UPLOAD_BYTES} byte upload limit")
                temp.write(block)
    except Exception:
        Path(temp_path).unlink(missing_ok=True)
        raise
    finally:
        await file.close()

    store = _store()
    try:
        store.db.ingestion_sessions.insert_one({
            "session_id": session_id,
            "filename": filename,
            "source": source.strip() or "shodan",
            "file_size_bytes": total_bytes,
            "upload_path": str(temp_path),
            "batch_size": BATCH_SIZE,
            "status": "queued",
            "created_at": _now(),
            "records_processed": 0,
            "new_observations": 0,
            "duplicate_observations": 0,
            "chunks_completed": 0,
            "account_count": 0,
        })
    finally:
        store.close()

    return {"session_id": session_id, "status": "queued", "filename": filename, "batch_size": BATCH_SIZE}


@app.get("/api/sessions")
def list_sessions(limit: int = 20):
    store = _store()
    try:
        docs = list(store.db.ingestion_sessions.find({}, {"_id": 0}).sort("created_at", -1).limit(max(1, min(limit, 100))))
        return {"sessions": docs}
    finally:
        store.close()


@app.get("/api/sessions/{session_id}")
def get_session(session_id: str):
    store = _store()
    try:
        session = store.db.ingestion_sessions.find_one({"session_id": session_id}, {"_id": 0})
        if not session:
            raise HTTPException(status_code=404, detail="Upload session not found")
        return {"session": session, "prospects": _session_prospects(store, session_id)}
    finally:
        store.close()


@app.get("/api/prospects")
def historical_prospects(limit: int = 200, q: Optional[str] = None):
    store = _store()
    try:
        query = {}
        if q:
            safe_q = re.escape(q)
            query["$or"] = [
                {"primary_domain": {"$regex": safe_q, "$options": "i"}},
                {"domains": {"$regex": safe_q, "$options": "i"}},
                {"company_name": {"$regex": safe_q, "$options": "i"}},
            ]
        accounts = list(store.db.accounts.find(query, {"_id": 0}).limit(max(1, min(limit, 1000))))
        rows = []
        for account in accounts:
            account_id = account["account_id"]
            context = store.db.account_contexts.find_one({"account_id": account_id}, {"_id": 0})
            insight_count = store.db.insights.count_documents({"account_id": account_id})
            technology_count = store.db.technology_fingerprints.count_documents({"account_ids": account_id})
            rows.append(build_prospect_row(account, context, insight_count, technology_count))
        rows.sort(key=lambda row: (row["signal_score"], row["asset_count"]), reverse=True)
        return {"prospects": rows, "total_returned": len(rows), "total_accounts": store.db.accounts.count_documents(query), "score_note": "Infrastructure signal score is a transparent data-coverage/exposure indicator, not a purchase probability."}
    finally:
        store.close()


@app.get("/api/prospects/{account_id}")
def prospect_detail(account_id: str, session_id: Optional[str] = None):
    store = _store()
    try:
        account = store.db.accounts.find_one({"account_id": account_id}, {"_id": 0})
        if not account:
            raise HTTPException(status_code=404, detail="Prospect not found")
        context = store.db.account_contexts.find_one({"account_id": account_id}, {"_id": 0})
        observation_filter = {}
        if session_id:
            session_links = list(store.db.session_observations.find(
                {"session_id": session_id, "account_ids": account_id}, {"_id": 0, "observation_id": 1}
            ))
            observation_ids = [item["observation_id"] for item in session_links]
            observation_filter = {"observation_id": {"$in": observation_ids}}
            session_asset_ids = {item.get("asset_id") for item in session_links if item.get("asset_id")}
            context = {
                "session_id": session_id,
                "session_observation_count": len(observation_ids),
                "infrastructure": {"unique_assets": len(session_asset_ids)},
                "data_quality": {"observation_count": len(observation_ids)},
            }
        insights = list(store.db.insights.find({"account_id": account_id, **observation_filter}, {"_id": 0}).sort("observed_at", -1).limit(100))
        technology_query = {"account_ids": account_id}
        if session_id:
            technology_query["evidence.observation_id"] = observation_filter.get("observation_id", {"$in": []})
        technologies = list(store.db.technology_fingerprints.find(technology_query, {"_id": 0}).limit(100))
        if session_id:
            context["technology_summary"] = {"total_technologies": len(technologies)}
        return {"account": account, "context": context, "insights": insights, "technologies": technologies}
    finally:
        store.close()


@app.get("/api/ai/stats")
def ai_discovery_stats():
    store = _store()
    try:
        ai_filter = {"analyzer": {"$in": ["gemma_unruled", "learned_rule"]}}
        return {
            "findings": store.db.insights.count_documents(ai_filter),
            "gemma_findings": store.db.insights.count_documents({"analyzer": "gemma_unruled"}),
            "learned_rule_findings": store.db.insights.count_documents({"analyzer": "learned_rule"}),
            "proposed_rules": store.db.learned_rules.count_documents({"source": "gemma", "status": "pending_validation"}),
            "active_rules": store.db.learned_rules.count_documents({"source": "gemma", "status": "active"}),
            "pending_jobs": store.db.llm_discovery_queue.count_documents({"status": "pending"}),
            "processing_jobs": store.db.llm_discovery_queue.count_documents({"status": "processing"}),
            "completed_jobs": store.db.llm_discovery_queue.count_documents({"status": "completed"}),
            "failed_jobs": store.db.llm_discovery_queue.count_documents({"status": "failed"}),
        }
    finally:
        store.close()


@app.get("/api/ai/findings")
def ai_discovery_findings(limit: int = 100, skip: int = 0, kind: str = "all", q: Optional[str] = None):
    store = _store()
    try:
        query = {"analyzer": {"$in": ["gemma_unruled", "learned_rule"]}}
        if kind == "gemma":
            query["analyzer"] = "gemma_unruled"
        elif kind == "learned_rule":
            query["analyzer"] = "learned_rule"
        if q:
            safe = re.escape(q)
            query["$or"] = [
                {"title": {"$regex": safe, "$options": "i"}},
                {"description": {"$regex": safe, "$options": "i"}},
                {"asset_ip": {"$regex": safe, "$options": "i"}},
                {"account_id": {"$regex": safe, "$options": "i"}},
            ]
        rows = list(store.db.insights.find(query, {"_id": 0}).sort("observed_at", -1).skip(max(0, skip)).limit(max(1, min(limit, 500))))
        # Resolve account labels without requiring every finding to have an account.
        account_ids = list({r.get("account_id") for r in rows if r.get("account_id")})
        accounts = {a["account_id"]: a for a in store.db.accounts.find({"account_id": {"$in": account_ids}}, {"_id": 0, "account_id": 1, "company_name": 1, "primary_domain": 1})}
        for row in rows:
            account = accounts.get(row.get("account_id"), {})
            row["company_name"] = account.get("company_name") or account.get("primary_domain") or row.get("asset_ip") or "Unattributed asset"
        total = store.db.insights.count_documents(query)
        return JSONResponse(content={"findings": rows, "total": total, "skip": max(0, skip), "limit": max(1, min(limit, 500))})
    finally:
        store.close()


@app.get("/ai-discoveries", response_class=HTMLResponse)
def ai_discoveries_page():
    return HTMLResponse(_AI_HTML)


_AI_HTML = r'''<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Firmable | AI Discoveries</title><style>
body{font-family:Inter,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;background:#f5f7fb;color:#172033;margin:0}.shell{max-width:1300px;margin:auto;padding:28px 20px}.top,.filters{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap}.card{background:white;border:1px solid #e5eaf1;border-radius:12px;padding:16px;margin:14px 0}.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}.num{font-size:25px;font-weight:750}.muted{color:#6b7280;font-size:12px}.field,select{padding:10px;border:1px solid #dce2ec;border-radius:8px;background:white}.btn{padding:10px 14px;border:0;border-radius:8px;background:#245bd6;color:white;cursor:pointer}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:11px;border-bottom:1px solid #edf0f5;vertical-align:top}th{color:#687386;background:#fafbfe}.pill{display:inline-block;padding:4px 8px;border-radius:20px;background:#edf2f8;font-size:11px}.finding{white-space:normal;min-width:260px}.detail{white-space:pre-wrap;background:#f8faff;padding:12px;border-radius:8px;margin-top:8px;max-width:650px}.back{color:#245bd6;text-decoration:none;font-weight:650}@media(max-width:850px){.stats{grid-template-columns:repeat(2,1fr)}.shell{padding:16px 10px}}</style></head><body><main class="shell"><div class="top"><div><h1>AI Discoveries</h1><div class="muted">Gemma-generated candidate findings and validated learned-rule findings. AI candidates are not automatically verified security issues.</div></div><a class="back" href="/">← Back to dashboard</a></div><section class="stats" id="stats"><div class="card"><div class="muted">AI findings</div><div class="num" id="findings">—</div></div><div class="card"><div class="muted">Proposed rules</div><div class="num" id="proposed">—</div></div><div class="card"><div class="muted">Active rules</div><div class="num" id="active">—</div></div><div class="card"><div class="muted">Queue pending / processing</div><div class="num" id="queue">—</div></div><div class="card"><div class="muted">Failed jobs</div><div class="num" id="failed">—</div></div></section><section class="card"><div class="filters"><div><select id="kind"><option value="all">All AI findings</option><option value="gemma">Direct Gemma candidates</option><option value="learned_rule">Learned-rule findings</option></select> <input id="q" class="field" placeholder="Search title, IP, account…"></div><button class="btn" id="refresh" type="button">Refresh</button></div><div style="overflow:auto;margin-top:14px"><table><thead><tr><th>Company / IP</th><th>Finding</th><th>Severity</th><th>Confidence</th><th>Origin</th><th>Observed</th><th>Evidence</th></tr></thead><tbody id="rows"><tr><td colspan="7">Loading…</td></tr></tbody></table></div><div class="muted" id="count" style="margin-top:12px"></div></section></main><script>const $ = id => document.getElementById(id);
const esc = value => String(value ?? "").replace(/[&<>"']/g, ch => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[ch]));
async function getJSON(url) {
  const response = await fetch(url, {headers: {"Accept": "application/json"}});
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
  return data;
}
async function stats() {
  try {
    const s = await getJSON("/api/ai/stats");
    $("findings").textContent = s.findings ?? 0;
    $("proposed").textContent = s.proposed_rules ?? 0;
    $("active").textContent = s.active_rules ?? 0;
    $("queue").textContent = `${s.pending_jobs ?? 0} / ${s.processing_jobs ?? 0}`;
    $("failed").textContent = s.failed_jobs ?? 0;
  } catch (error) {
    $("findings").textContent = "—";
    $("count").textContent = `Could not load AI statistics: ${error.message}`;
  }
}
async function load() {
  $("rows").innerHTML = '<tr><td colspan="7">Loading findings…</td></tr>';
  try {
    const params = new URLSearchParams({kind: $("kind").value, q: $("q").value.trim(), limit: "100"});
    const data = await getJSON("/api/ai/findings?" + params.toString());
    const findings = data.findings || [];
    $("rows").innerHTML = findings.length ? findings.map((f, i) => `
      <tr><td><b>${esc(f.company_name || "Unattributed asset")}</b>
        <div class="muted">${esc(f.asset_ip || "")} · ${esc(f.account_id || "no account")}</div></td>
      <td class="finding"><b>${esc(f.title || "Untitled finding")}</b><div>${esc(f.description || "")}</div></td>
      <td><span class="pill">${esc(f.severity || "unknown")}</span></td>
      <td>${f.confidence == null ? "—" : Math.round(Number(f.confidence) * 100) + "%"}</td>
      <td>${esc(f.analyzer || "unknown")}</td><td>${esc(f.observed_at || "—")}</td>
      <td><button class="btn" data-evidence="${i}">Evidence</button>
        <pre class="detail" id="ev${i}" hidden>${esc(JSON.stringify(f.evidence || {}, null, 2))}
Observation: ${esc(f.observation_id || "—")}</pre></td></tr>`).join("") :
      '<tr><td colspan="7">No AI findings match this filter. Completed Gemma jobs can legitimately produce zero findings.</td></tr>';
    $("count").textContent = `Showing ${findings.length} of ${data.total ?? findings.length} findings`;
  } catch (error) {
    $("rows").innerHTML = `<tr><td colspan="7">Could not load findings: ${esc(error.message)}</td></tr>`;
    $("count").textContent = "Check the API response and server logs.";
  }
}
$("rows").addEventListener("click", event => {
  const button = event.target.closest("[data-evidence]");
  if (!button) return;
  const panel = $("ev" + button.dataset.evidence);
  panel.hidden = !panel.hidden;
  button.textContent = panel.hidden ? "Evidence" : "Hide evidence";
});
$("kind").addEventListener("change", load);
$("q").addEventListener("keydown", event => { if (event.key === "Enter") load(); });
$("refresh").addEventListener("click", () => { stats(); load(); });
stats(); load(); setInterval(() => { stats(); load(); }, 15000);</script></body></html>'''

_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Firmable | Sales Intelligence</title>
<style>
:root{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#172033;background:#f5f7fb;font-synthesis:none}*{box-sizing:border-box}body{margin:0}.shell{max-width:1600px;width:100%;margin:auto;padding:28px 28px}.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}.brand{font-weight:750;font-size:20px;letter-spacing:-.4px}.muted{color:#697386}.sub{font-size:13px;color:#697386;margin-top:5px}.layout{display:grid;grid-template-columns:minmax(270px,310px) minmax(0,1fr);gap:18px;align-items:start}.panel,.stat{background:white;border:1px solid #e6eaf1;border-radius:13px;box-shadow:0 2px 8px #14213d08}.panel{padding:19px}.panel h2{font-size:16px;margin:0 0 14px}.upload{border:1px dashed #b9c4d5;border-radius:10px;padding:18px;text-align:center;background:#fafcff}.upload input{width:100%;margin:12px 0}.btn{border:0;background:#245bd6;color:#fff;border-radius:8px;padding:10px 15px;font-weight:650;cursor:pointer}.btn:disabled{opacity:.55;cursor:wait}.field{width:100%;padding:10px;border:1px solid #dce2ec;border-radius:8px;background:white;margin:6px 0 12px}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:18px}.stat{padding:15px 17px}.stat .num{font-size:25px;font-weight:750;margin-top:5px}.stat .label{font-size:12px;color:#697386}.tabs{display:flex;gap:7px;margin-bottom:14px}.tab{padding:9px 13px;border:1px solid #e0e5ee;background:white;border-radius:8px;cursor:pointer;color:#4b5565}.tab.active{background:#eaf0ff;border-color:#c8d7ff;color:#1d4fc4;font-weight:650}.tablewrap{overflow:auto;max-width:100%}.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.field.compact{width:auto;min-width:135px;margin:0}.prospect-table{min-width:1160px}.score-cell{font-variant-numeric:tabular-nums;font-weight:750}.score-sub{display:block;font-size:10px;color:#778195;font-weight:500;margin-top:2px}.prospect-table th{position:sticky;top:0;z-index:1}.prospect-table td:first-child{white-space:normal;min-width:240px;max-width:380px}.domain-list{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:360px}.session-name{display:block;max-width:245px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:#687386;font-weight:600;background:#fafbfe}th,td{padding:12px 10px;border-bottom:1px solid #edf0f5;white-space:nowrap}.domain{font-weight:650;color:#1d2a40}.pill{display:inline-block;padding:4px 8px;border-radius:99px;background:#eef2f8;color:#48556b;font-size:11px;font-weight:700}.p1{background:#e8f7ee;color:#167344}.p2{background:#edf3ff;color:#245bd6}.p3{background:#fff5df;color:#966500}.p4{background:#f0f1f4;color:#697386}.link{color:#245bd6;cursor:pointer;font-weight:600}.progress{height:7px;background:#edf0f5;border-radius:8px;overflow:hidden;margin-top:9px}.bar{height:100%;width:0;background:#2d69dc;transition:width .3s}.session{padding:10px 0;border-bottom:1px solid #edf0f5;cursor:pointer}.session:last-child{border:0}.empty{padding:30px;text-align:center;color:#7a8495}.note{font-size:12px;color:#697386;line-height:1.5}#prospectDetail{position:fixed;inset:0;z-index:1000;display:none}#prospectDetail.open{display:block}.detail-backdrop{position:absolute;inset:0;background:rgba(15,23,42,.48);backdrop-filter:blur(2px)}.detail-drawer{position:absolute;right:0;top:0;height:100%;width:min(760px,94vw);overflow:auto;background:#f6f8fc;box-shadow:-12px 0 40px #0f172a26;padding:24px}.drawer-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;padding-bottom:18px;border-bottom:1px solid #e4e9f1}.drawer-title{font-size:22px;font-weight:760;letter-spacing:-.5px;overflow-wrap:anywhere}.drawer-close{border:1px solid #d9e0ea;background:white;border-radius:9px;padding:8px 12px;cursor:pointer;font-size:18px}.detail-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin:18px 0}.detail-card{background:white;border:1px solid #e5eaf1;border-radius:12px;padding:15px;min-width:0}.detail-card h3{font-size:14px;margin:0 0 12px}.detail-score{font-size:27px;font-weight:780;letter-spacing:-.5px}.detail-label{font-size:11px;color:#758096;margin-top:3px}.detail-section{background:white;border:1px solid #e5eaf1;border-radius:12px;padding:17px;margin-top:14px}.detail-section h3{font-size:14px;margin:0 0 12px}.detail-metrics{display:flex;gap:22px;flex-wrap:wrap}.detail-metric strong{display:block;font-size:20px}.detail-metric span{font-size:11px;color:#758096}.detail-list{display:flex;flex-wrap:wrap;gap:7px}.detail-chip{display:inline-block;padding:6px 9px;border-radius:7px;background:#eef2f8;color:#344256;font-size:12px;overflow-wrap:anywhere}.detail-domain{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px}.detail-finding{padding:10px 0;border-top:1px solid #edf0f5}.detail-finding:first-of-type{border-top:0}.detail-finding strong{font-size:13px}.detail-finding .note{margin-top:4px}.detail-section details{margin-top:10px}.detail-section summary{cursor:pointer;color:#245bd6;font-size:12px;font-weight:650}.detail-warning{font-size:11px;color:#7b8494;line-height:1.5;margin-top:10px}.hidden{display:none!important}@media(max-width:850px){.detail-drawer{padding:17px}.detail-grid{grid-template-columns:1fr}}@media(max-width:850px){.layout{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}.shell{padding:18px 12px}}
</style></head><body><div class="shell"><header class="top"><div><div class="brand">Firmable <span style="color:#245bd6">/ Intelligence</span></div><div class="sub">Find and prioritize businesses using evidence from their external infrastructure.</div></div><span class="pill">Global prospecting</span><a href="/ai-discoveries" style="color:#245bd6;font-weight:650;text-decoration:none">AI Discoveries ↗</a></header>
<div class="stats"><div class="stat"><div class="label">Historical accounts</div><div class="num" id="totalAccounts">—</div></div><div class="stat"><div class="label">P1 prospects</div><div class="num" id="p1Count">—</div></div><div class="stat"><div class="label">Assets observed</div><div class="num" id="assetsTotal">—</div></div><div class="stat"><div class="label">Completed uploads</div><div class="num" id="uploadCount">—</div></div></div>
<div class="layout"><aside><section class="panel"><h2>Upload Shodan data</h2><form id="uploadForm"><div class="upload"><strong>Upload a large JSON file</strong><div class="note">Large JSON array or JSONL · uploaded in chunks, processed in batches of 20</div><input id="file" name="file" type="file" accept=".json,.jsonl,.ndjson" required></div><label class="note" for="source">Data source</label><input class="field" id="source" name="source" value="shodan"><button class="btn" id="uploadBtn" type="submit">Start ingestion</button></form><div id="uploadStatus" class="detail hidden"></div><div class="progress hidden" id="progress"><div class="bar" id="progressBar"></div></div></section>
<section class="panel" style="margin-top:16px"><h2>Upload history</h2><div id="sessions"><div class="empty">Loading sessions…</div></div></section></aside>
<main><section class="panel"><div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap"><div><h2 style="margin-bottom:4px">Potential clients</h2><div class="note">Historical view combines data across all upload sessions.</div></div><div class="toolbar"><input id="search" class="field" style="max-width:240px;margin:0" placeholder="Search company domain…"><select id="priorityFilter" class="field compact"><option value="all">All priorities</option><option>P1</option><option>P2</option><option>P3</option><option>P4</option></select><select id="sortBy" class="field compact"><option value="risk_desc">Security risk: high to low</option><option value="risk_asc">Security risk: low to high</option><option value="infra_desc">Infrastructure: high to low</option><option value="infra_asc">Infrastructure: low to high</option><option value="assets_desc">Assets: high to low</option><option value="findings_desc">Findings: high to low</option><option value="name_asc">Company: A–Z</option></select></div></div><div class="tabs" style="margin-top:16px"><button class="tab active" id="historicalTab">All historical data</button><button class="tab" id="sessionTab" disabled>Selected upload</button></div><div class="tablewrap"><table class="prospect-table"><thead><tr><th>Business / domain</th><th>Security priority</th><th>Infrastructure score</th><th>Security risk score</th><th>Assets</th><th>Findings</th><th>Product opportunities</th><th></th></tr></thead><tbody id="prospects"><tr><td colspan="8" class="empty">Loading prospects…</td></tr></tbody></table></div><div class="note" style="margin-top:12px">Infrastructure score measures attributable footprint (assets, domains and technologies). Security risk score weights stored findings by severity. Neither is a purchase-probability score; zero recorded risk does not mean the account is secure. Domain-to-company ownership is not independently verified.</div><div id="prospectDetail" aria-hidden="true"><div class="detail-backdrop" data-close-detail></div><aside class="detail-drawer" role="dialog" aria-modal="true" aria-label="Account details"><div id="prospectDetailContent"></div></aside></div></section></main></div></div>
<script>
let selectedSession=null, currentMode='historical', pollHandle=null;
const $=id=>document.getElementById(id);
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function priorityClass(p) {
    return ({P1:'p1', P2:'p2', P3:'p3', P4:'p4'})[p] || 'pill';
}

// Register click handler only once.
$('prospects').addEventListener('click', e => {
    const view = e.target.closest('[data-account-id]');
    if (!view) return;

    const accountId = view.dataset.accountId;
    if (accountId) showDetail(accountId);
});

let prospectRows = [];
function renderRows(rows) {
    const priority = $('priorityFilter').value;
    const sortBy = $('sortBy').value;
    const query = $('search').value.trim().toLocaleLowerCase();
    let visible = rows.filter(r => {
        const priorityMatch = priority === 'all' || r.priority === priority;
        const searchText = [r.company_name, r.domain, ...(r.domains || [])].filter(Boolean).join(' ').toLocaleLowerCase();
        return priorityMatch && (!query || searchText.includes(query));
    });
    const value = (row, key) => {
        const n = Number(row[key]);
        return Number.isFinite(n) ? n : 0;
    };
    const descending = key => (a,b) => value(b,key) - value(a,key);
    const ascending = key => (a,b) => value(a,key) - value(b,key);
    const sorters = {
        risk_desc: descending('security_risk_score'),
        risk_asc: ascending('security_risk_score'),
        infra_desc: descending('infrastructure_score'),
        infra_asc: ascending('infrastructure_score'),
        assets_desc: descending('asset_count'),
        findings_desc: descending('insight_count'),
        name_asc: (a,b) => String(a.company_name || a.domain || '').localeCompare(String(b.company_name || b.domain || '')),
    };
    visible.sort(sorters[sortBy] || descending('security_risk_score'));
    $('prospects').innerHTML = visible.length ? visible.map(r => `
      <tr><td><strong>${esc(r.company_name || r.domain || 'Unknown')}</strong>
        <span class="note domain-list" title="${esc((r.domains||[]).join(', '))}">${esc((r.domains||[]).slice(0,3).join(', '))}${(r.domains||[]).length>3?` · +${r.domains.length-3} more`:''}</span></td>
      <td><span class="pill ${priorityClass(r.priority)}">${esc(r.priority)}</span></td>
      <td class="score-cell">${value(r,'infrastructure_score')}/100<span class="score-sub">Infrastructure footprint</span></td>
      <td class="score-cell">${value(r,'security_risk_score')}/100<span class="score-sub">${value(r,'insight_count')} stored findings</span></td>
      <td>${value(r,'asset_count')}</td><td>${value(r,'insight_count')}</td>
      <td>${(r.recommended_products||[]).map(p=>`<span class="pill">${esc(p.name)}</span>`).join(' ')||'<span class="muted">Needs enrichment</span>'}</td>
      <td><span class="link" data-account-id="${esc(r.account_id)}">View</span></td></tr>`).join('')
      : '<tr><td colspan="8" class="empty">No prospects match these filters.</td></tr>';
}
async function loadProspects() {
    const q = $('search').value.trim();
    const url = currentMode === 'session' && selectedSession
      ? `/api/sessions/${encodeURIComponent(selectedSession)}`
      : `/api/prospects?q=${encodeURIComponent(q)}&limit=1000`;
    try {
      const response = await fetch(url);
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
      prospectRows = data.prospects || [];
      renderRows(prospectRows);
      if (currentMode === 'session') $('sessionTab').textContent = 'Selected upload';
    } catch (error) {
      $('prospects').innerHTML = `<tr><td colspan="7" class="empty">Could not load prospects: ${esc(error.message)}</td></tr>`;
    }
}
async function loadStats(){try{const [p,s]=await Promise.all([fetch('/api/prospects?limit=1000').then(r=>r.json()),fetch('/api/sessions').then(r=>r.json())]);$('totalAccounts').textContent=p.total_accounts??p.total_returned??'—';$('p1Count').textContent=(p.prospects||[]).filter(x=>x.priority==='P1').length;$('assetsTotal').textContent=(p.prospects||[]).reduce((n,x)=>n+x.asset_count,0);$('uploadCount').textContent=(s.sessions||[]).filter(x=>x.status==='completed').length;renderSessions(s.sessions||[])}catch(e){}}
function renderSessions(items){$('sessions').innerHTML=items.length?items.map(s=>`<div class="session" onclick="selectSession('${esc(s.session_id)}')"><div style="display:flex;justify-content:space-between;gap:8px"><strong class="session-name" title="${esc(s.filename||'Upload')}">${esc(s.filename||'Upload')}</strong><span class="pill">${esc(s.status)}</span></div><div class="note">${new Date(s.created_at).toLocaleString()} · ${s.records_processed||0} records · ${s.chunks_completed||0} batches</div></div>`).join(''):'<div class="empty">No uploads yet.</div>'}
async function selectSession(id){closeDetail();selectedSession=id;currentMode='session';$('sessionTab').disabled=false;$('sessionTab').classList.add('active');$('historicalTab').classList.remove('active');closeDetail();await loadProspects();}
let openDetailAccount = null;
function closeDetail(){
  $('prospectDetail').classList.remove('open');
  $('prospectDetail').setAttribute('aria-hidden','true');
  $('prospectDetailContent').innerHTML='';
  openDetailAccount=null;
}
$('prospectDetail').addEventListener('click',e=>{if(e.target.closest('[data-close-detail]')||e.target.closest('[data-close-button]'))closeDetail()});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&openDetailAccount)closeDetail()});
function detailSection(title,body){return `<section class="detail-section"><h3>${title}</h3>${body}</section>`}
async function showDetail(id){
  if(openDetailAccount===id){closeDetail();return;}
  openDetailAccount=id;
  $('prospectDetail').classList.add('open');
  $('prospectDetail').setAttribute('aria-hidden','false');
  $('prospectDetailContent').innerHTML='<div class="detail-section">Loading account details…</div>';
  try{
    const detailUrl='/api/prospects/'+encodeURIComponent(id)+(currentMode==='session'&&selectedSession?'?session_id='+encodeURIComponent(selectedSession):'');
    const response=await fetch(detailUrl);const d=await response.json();
    if(!response.ok)throw new Error(d.detail||`Request failed: ${response.status}`);
    const a=d.account||{},c=d.context||{},row=prospectRows.find(x=>x.account_id===id)||{};
    const domains=[...new Set((a.domains||[]).filter(Boolean))].sort();
    const techCounts=new Map();
    for(const t of (d.technologies||[])){const name=String(t.technology||'').trim();if(name)techCounts.set(name,(techCounts.get(name)||0)+1)}
    const technologies=[...techCounts.entries()].sort((x,y)=>y[1]-x[1]);
    const findings=d.insights||[];
    const domainMarkup=domains.length?`<div class="detail-list">${domains.slice(0,12).map(x=>`<span class="detail-chip detail-domain">${esc(x)}</span>`).join('')}</div>${domains.length>12?`<details><summary>Show all ${domains.length} associated domains</summary><div class="detail-list" style="margin-top:10px">${domains.slice(12).map(x=>`<span class="detail-chip detail-domain">${esc(x)}</span>`).join('')}</div></details>`:''}`:'<div class="note">No associated domains recorded.</div>';
    const techMarkup=technologies.length?`<div class="detail-list">${technologies.slice(0,18).map(([name,count])=>`<span class="detail-chip">${esc(name)}${count>1?` · ${count}`:''}</span>`).join('')}</div>${technologies.length>18?`<details><summary>Show all ${technologies.length} detected technologies</summary><div class="detail-list" style="margin-top:10px">${technologies.slice(18).map(([name,count])=>`<span class="detail-chip">${esc(name)}${count>1?` · ${count}`:''}</span>`).join('')}</div></details>`:''}`:'<div class="note">No technology fingerprints available.</div>';
    const findingMarkup=findings.length?findings.slice(0,20).map(i=>`<div class="detail-finding"><strong>${esc(i.title||i.finding||'Untitled finding')}</strong><div class="note">${esc(i.severity||'Unrated')} · ${esc(i.status||'Status unavailable')}${i.confidence!=null?` · confidence ${esc(i.confidence)}`:''}</div></div>`).join('')+(findings.length>20?`<details><summary>Show remaining ${findings.length-20} findings</summary>${findings.slice(20).map(i=>`<div class="detail-finding"><strong>${esc(i.title||i.finding||'Untitled finding')}</strong><div class="note">${esc(i.severity||'Unrated')} · ${esc(i.status||'Status unavailable')}</div></div>`).join('')}</details>`:''):'<div class="note">No stored security findings for this account.</div>';
    $('prospectDetailContent').innerHTML=`
      <div class="drawer-head"><div><div class="muted" style="font-size:11px;text-transform:uppercase;letter-spacing:.08em">Account details</div><div class="drawer-title">${esc(a.primary_domain||row.domain||row.company_name||'Unknown account')}</div><div class="note" style="margin-top:7px">${esc(a.identity_confidence||'Domain association not verified')}</div></div><button class="drawer-close" type="button" data-close-button aria-label="Close details">×</button></div>
      <div class="detail-grid"><div class="detail-card"><div class="detail-score">${Number(row.infrastructure_score)||0}<span style="font-size:13px;color:#778195"> / 100</span></div><div style="font-weight:650;font-size:13px">Infrastructure footprint</div><div class="detail-label">Assets, domains and technology coverage</div></div><div class="detail-card"><div class="detail-score">${Number(row.security_risk_score)||0}<span style="font-size:13px;color:#778195"> / 100</span></div><div style="font-weight:650;font-size:13px">Security risk</div><div class="detail-label">Weighted score from stored finding severity</div></div></div>
      ${detailSection('Infrastructure overview',`<div class="detail-metrics"><div class="detail-metric"><strong>${c.infrastructure?.unique_assets||0}</strong><span>Unique assets</span></div><div class="detail-metric"><strong>${c.data_quality?.observation_count||0}</strong><span>Observations</span></div><div class="detail-metric"><strong>${c.technology_summary?.total_technologies||technologies.length}</strong><span>Technology records</span></div></div>`)}
      ${detailSection(`Security findings (${findings.length})`,findingMarkup)}
      ${detailSection(`Detected technologies (${technologies.length} unique)`,techMarkup)}
      ${detailSection(`Associated domains (${domains.length})`,domainMarkup)}
      <div class="detail-warning">A zero security-risk score means no findings are currently recorded; it does not establish that the account is secure. Domain association is not independent proof of company ownership. Technology counts show observed fingerprints and may include repeated observations.</div>`;
  }catch(e){$('prospectDetailContent').innerHTML=`<div class="drawer-head"><strong>Could not load account details</strong><button class="drawer-close" type="button" data-close-button>×</button></div><div class="detail-section"><div class="note">${esc(e.message||'Unknown error')}</div></div>`;}
}
$('uploadForm').addEventListener('submit',async e=>{e.preventDefault();const f=$('file').files[0];if(!f)return;$('uploadBtn').disabled=true;$('uploadBtn').textContent='Uploading…';$('uploadStatus').classList.remove('hidden');$('progress').classList.remove('hidden');$('progressBar').style.width='0%';$('uploadStatus').textContent='Creating upload session…';let sessionId=null;try{const init=await fetch('/api/uploads/init',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:f.name,file_size:f.size,source:$('source').value||'shodan'})});const meta=await init.json();if(!init.ok)throw new Error(meta.detail||'Could not initialize upload');sessionId=meta.session_id;selectedSession=sessionId;currentMode='session';$('sessionTab').disabled=false;$('sessionTab').classList.add('active');$('historicalTab').classList.remove('active');const chunkSize=meta.chunk_size_bytes;for(let index=0;index<meta.total_chunks;index++){const chunk=f.slice(index*chunkSize,Math.min(f.size,(index+1)*chunkSize));const fd=new FormData();fd.append('file',chunk,'chunk.bin');const response=await fetch(`/api/uploads/${sessionId}/chunks/${index}`,{method:'PUT',body:fd});const result=await response.json();if(!response.ok)throw new Error(result.detail||`Chunk ${index} failed`);const pct=Math.round(((index+1)/meta.total_chunks)*100);$('progressBar').style.width=pct+'%';$('uploadStatus').innerHTML=`<strong>Uploading file… ${pct}%</strong><div class="note">${index+1} of ${meta.total_chunks} upload chunks transferred · session ${esc(sessionId)}</div>`}const complete=await fetch(`/api/uploads/${sessionId}/complete`,{method:'POST'});const queued=await complete.json();if(!complete.ok)throw new Error(queued.detail||'Could not complete upload');$('uploadStatus').innerHTML=`<strong>Upload complete · ingestion queued</strong><div class="note">Session: ${esc(sessionId)}</div><div class="note">The server will now process the file in batches of 20 records.</div>`;watchSession(sessionId);loadStats()}catch(err){$('uploadStatus').textContent=(sessionId?`Session ${sessionId}: `:'')+err.message;if(sessionId){await fetch(`/api/uploads/${sessionId}/abort`,{method:'POST'}).catch(()=>{});loadStats()}}finally{$('uploadBtn').disabled=false;$('uploadBtn').textContent='Start ingestion';$('file').value=''}});
async function watchSession(id){if(pollHandle)clearInterval(pollHandle);$('progress').classList.remove('hidden');pollHandle=setInterval(async()=>{try{const d=await fetch('/api/sessions/'+id).then(r=>r.json());const s=d.session||{};const pct=s.records_received?Math.min(100,Math.round((s.records_processed||0)/s.records_received*100)):0;$('progressBar').style.width=(s.status==='completed'?100:Math.max(8,pct))+'%';$('uploadStatus').innerHTML=`<strong>${esc(s.status)}</strong><div class="note">${s.records_processed||0} records processed · ${s.chunks_completed||0} batches of 20 · ${s.new_observations||0} new observations · ${s.duplicate_observations||0} duplicates</div>${s.error?`<div class="note">${esc(s.error)}</div>`:''}`;renderRows(d.prospects||[]);await loadStats();if(['completed','failed'].includes(s.status)){clearInterval(pollHandle);pollHandle=null;$('progressBar').style.width='100%'}}catch(e){}},2000)}
$('historicalTab').onclick=()=>{closeDetail();currentMode='historical';$('historicalTab').classList.add('active');$('sessionTab').classList.remove('active');closeDetail();loadProspects()};$('sessionTab').onclick=()=>{if(selectedSession)selectSession(selectedSession)};
let searchTimer=null;
$('search').addEventListener('input',()=>{if(currentMode==='historical'){clearTimeout(searchTimer);searchTimer=setTimeout(loadProspects,300)}else{renderRows(prospectRows)}});
$('priorityFilter').addEventListener('change',()=>renderRows(prospectRows));
$('sortBy').addEventListener('change',()=>renderRows(prospectRows));
// Prevent overlapping refresh requests.
let dashboardRefreshRunning = false;

async function refreshDashboard() {
    if (dashboardRefreshRunning) return;

    dashboardRefreshRunning = true;

    try {
        // Refresh KPI cards and upload history.
        await loadStats();

        // Refresh whichever prospect view is currently selected.
        await loadProspects();

        // Refresh the selected session's progress and status,
        // including when it was opened from upload history.
        if (currentMode === 'session' && selectedSession) {
            const response = await fetch(
                `/api/sessions/${encodeURIComponent(selectedSession)}`,
                { cache: 'no-store' }
            );

            if (response.ok) {
                const data = await response.json();
                const s = data.session || {};

                renderRows(data.prospects || []);

                if (!$('uploadStatus').classList.contains('hidden')) {
                    const received = Number(s.records_received) || 0;
                    const processed = Number(s.records_processed) || 0;
                    const pct = received
                        ? Math.min(100, Math.round(processed / received * 100))
                        : 0;

                    $('progressBar').style.width =
                        (s.status === 'completed' ? 100 : Math.max(8, pct)) + '%';

                    $('uploadStatus').innerHTML = `
                        <strong>${esc(s.status)}</strong>
                        <div class="note">
                            ${processed} records processed ·
                            ${s.chunks_completed || 0} batches ·
                            ${s.new_observations || 0} new observations ·
                            ${s.duplicate_observations || 0} duplicates
                        </div>
                        ${s.error ? `<div class="note">${esc(s.error)}</div>` : ''}
                    `;
                }
            }
        }
    } catch (error) {
        console.error('Dashboard refresh failed:', error);
    } finally {
        dashboardRefreshRunning = false;
    }
}

// Initial load.
refreshDashboard();

// Automatic refresh every 5 seconds.
setInterval(refreshDashboard, 5000);
</script></body></html>'''
