"""lab_ci: 教材用の最小 CI/CD デプロイ受け口（架空・演習専用）— 修正版。

Git ホスティング役からの webhook（POST /hooks/deploy）を受け取り、静的サイトの成果物を
公開用ボリューム（/srv/site/<site>/）へ配置する。

webhook の送信元との約束:
  - 本文（JSON）全体の HMAC-SHA256 を `X-Lab-Signature-256: sha256=<hex>` ヘッダーで付けて送る。
  - 共有秘密は環境変数 LAB_CI_WEBHOOK_SECRET。
  - 本文の形: {"repository": "...", "ref": "refs/heads/main", "site": "campaign" | "www",
              "files": {"<name>.html": "<content>", ...}}

修正点:
  - 層1: 署名を定数時間比較で検証し、署名なし・形式不正・鍵違い・改ざんは 401 で拒否する（秘密が空なら全て拒否）。
  - 層2: 管理API（/api/jobs）はループバック（127.0.0.1 / ::1）からの参照のみ許可する。
  - 層3: 決済DBへの接続をやめた（寄付集計は CI の役割から外した）。
  - 層4: 受理・拒否の両方を ci_deploy_audit に記録する（本文・秘密・署名値は記録しない）。
         本文は上限付きストリーミングで読み込み、受理時は一時配置→DB（履歴＋監査）同一トランザクション確定→公開差し替えの順で行う。
"""
import hashlib
import hmac
import json
import os
import re
import shutil
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

SERVICE = "jusnity-ci-deploy-lab"
VARIANT = "hardened-solution"

SITE_ROOT = Path(os.environ.get("LAB_SITE_ROOT", "/srv/site"))
SEED_ROOT = Path(__file__).with_name("seed_site")
ALLOWED_SITES = ("campaign", "www")
FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(html|css|js|json|txt)$")
SIG_RE = re.compile(r"^sha256=[0-9a-f]{64}$")
MAX_BODY = 256 * 1024
MAX_FILES = 20
MAX_FILE_CHARS = 64 * 1024

CI_DB = os.environ["CI_DATABASE_URL"]
WEBHOOK_SECRET = os.environ.get("LAB_CI_WEBHOOK_SECRET", "").encode()


def seed_site() -> None:
    os.umask(0o022)
    for site in ALLOWED_SITES:
        dst = SITE_ROOT / site
        if (dst / "index.html").exists():
            continue
        dst.mkdir(parents=True, exist_ok=True)
        for f in sorted((SEED_ROOT / site).iterdir()):
            shutil.copyfile(f, dst / f.name)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed_site()
    yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


def signature_ok(body: bytes, header: str | None) -> bool:
    if not WEBHOOK_SECRET or not header or not SIG_RE.fullmatch(header):
        return False
    expected = "sha256=" + hmac.new(WEBHOOK_SECRET, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


def validate(payload) -> tuple[str | None, dict[str, str] | None, str | None]:
    if not isinstance(payload, dict):
        return None, None, "payload_must_be_object"
    if payload.get("ref") != "refs/heads/main":
        return None, None, "unsupported_ref"
    site = payload.get("site")
    if site not in ALLOWED_SITES:
        return None, None, "unknown_site"
    files = payload.get("files")
    if not isinstance(files, dict) or not (1 <= len(files) <= MAX_FILES):
        return site, None, "invalid_files"
    for name, content in files.items():
        if not isinstance(name, str) or not FILE_RE.fullmatch(name):
            return site, None, "invalid_file_name"
        if not isinstance(content, str) or len(content) > MAX_FILE_CHARS:
            return site, None, "invalid_file_content"
    return site, files, None


async def read_body_limited(request: Request, limit: int) -> tuple[bytes, bool]:
    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            if int(cl) > limit:
                return b"", True
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            return b"".join(chunks)[:limit], True
        chunks.append(chunk)
    return b"".join(chunks), False


def stage_files(site: str, files: dict[str, str]) -> list[tuple[str, str, Path]]:
    os.umask(0o022)
    dst = SITE_ROOT / site
    dst.mkdir(parents=True, exist_ok=True)
    staged: list[tuple[str, str, Path]] = []
    try:
        for name, content in sorted(files.items()):
            fd, tmp = tempfile.mkstemp(dir=dst, prefix=".deploy-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(content)
                os.chmod(tmp, 0o644)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            staged.append((name, tmp, dst / name))
    except Exception:
        cleanup_staged_files(staged)
        raise
    return staged


def cleanup_staged_files(staged: list[tuple[str, str, Path]]) -> None:
    for _, tmp, _ in staged:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def commit_staged_files(staged: list[tuple[str, str, Path]]) -> list[str]:
    written: list[str] = []
    for name, tmp, target in staged:
        os.replace(tmp, target)
        written.append(name)
    return written


def audit(source_addr: str, site: str | None, decision: str, reason: str,
          body_sha256: str, file_count: int | None) -> None:
    with psycopg.connect(CI_DB, connect_timeout=3) as conn:
        conn.execute(
            "INSERT INTO ci_deploy_audit (source_addr, site, decision, reason, body_sha256, file_count) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (source_addr, site, decision, reason, body_sha256, file_count),
        )


def record_deploy_and_audit(
    site: str, ref: str, file_count: int, source_addr: str, body_sha256: str
) -> int:
    with psycopg.connect(CI_DB, connect_timeout=3) as conn:
        row = conn.execute(
            "INSERT INTO ci_jobs (site, ref, file_count, status, source_addr) "
            "VALUES (%s, %s, %s, 'deployed', %s) RETURNING job_id",
            (site, ref, file_count, source_addr),
        ).fetchone()
        conn.execute(
            "INSERT INTO ci_deploy_audit (source_addr, site, decision, reason, body_sha256, file_count) "
            "VALUES (%s, %s, 'accepted', 'deployed', %s, %s)",
            (source_addr, site, body_sha256, file_count),
        )
    return row[0]


@app.get("/ready")
def ready():
    try:
        with psycopg.connect(CI_DB, connect_timeout=2) as conn:
            conn.execute("SELECT 1").fetchone()
    except psycopg.Error:
        return JSONResponse({"service": SERVICE, "variant": VARIANT, "ci_db": False}, status_code=503)
    return {"service": SERVICE, "variant": VARIANT, "sites": list(ALLOWED_SITES), "ci_db": True}


@app.post("/hooks/deploy")
async def deploy(request: Request):
    source_addr = request.client.host if request.client else "unknown"
    body, too_large = await read_body_limited(request, MAX_BODY)
    body_sha256 = hashlib.sha256(body).hexdigest()

    if too_large:
        audit(source_addr, None, "rejected_invalid", "payload_too_large", body_sha256, None)
        return JSONResponse({"detail": "payload_too_large"}, status_code=413)

    if not signature_ok(body, request.headers.get("x-lab-signature-256")):
        audit(source_addr, None, "rejected_signature", "invalid_signature", body_sha256, None)
        return JSONResponse({"detail": "invalid_signature"}, status_code=401)

    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        audit(source_addr, None, "rejected_invalid", "invalid_json", body_sha256, None)
        return JSONResponse({"detail": "invalid_json"}, status_code=400)

    site, files, err = validate(payload)
    if err:
        audit(source_addr, site, "rejected_invalid", err, body_sha256, None)
        return JSONResponse({"detail": err}, status_code=400)

    staged = stage_files(site, files)
    try:
        job_id = record_deploy_and_audit(site, payload["ref"], len(staged), source_addr, body_sha256)
    except Exception:
        cleanup_staged_files(staged)
        raise
    written = commit_staged_files(staged)
    return {"status": "deployed", "job_id": job_id, "site": site, "files": written}


@app.get("/api/jobs")
def list_jobs(request: Request):
    client_host = request.client.host if request.client else ""
    if client_host not in ("127.0.0.1", "::1"):
        return JSONResponse({"detail": "loopback_only"}, status_code=403)
    with psycopg.connect(CI_DB, connect_timeout=3) as conn:
        rows = conn.execute(
            "SELECT job_id, site, ref, file_count, status, source_addr, created_at::text "
            "FROM ci_jobs ORDER BY job_id DESC LIMIT 50"
        ).fetchall()
    keys = ("job_id", "site", "ref", "file_count", "status", "source_addr", "created_at")
    return {"jobs": [dict(zip(keys, r)) for r in rows]}
