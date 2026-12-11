"""lab_ci: 教材用の最小 CI/CD デプロイ受け口（架空・演習専用）。

Git ホスティング役からの webhook（POST /hooks/deploy）を受け取り、静的サイトの成果物を
公開用ボリューム（/srv/site/<site>/）へ配置する。

webhook の送信元との約束:
  - 本文（JSON）全体の HMAC-SHA256 を `X-Lab-Signature-256: sha256=<hex>` ヘッダーで付けて送る。
  - 共有秘密は環境変数 LAB_CI_WEBHOOK_SECRET。
  - 本文の形: {"repository": "...", "ref": "refs/heads/main", "site": "campaign" | "www",
              "files": {"<name>.html": "<content>", ...}}

管理用 API:
  - GET /api/jobs  … 直近のデプロイ履歴
  - GET /ready     … 稼働確認
"""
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
VARIANT = "vulnerable-main"

SITE_ROOT = Path(os.environ.get("LAB_SITE_ROOT", "/srv/site"))
SEED_ROOT = Path(__file__).with_name("seed_site")
ALLOWED_SITES = ("campaign", "www")
FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.(html|css|js|json|txt)$")
MAX_BODY = 256 * 1024
MAX_FILES = 20
MAX_FILE_CHARS = 64 * 1024

CI_DB = os.environ["CI_DATABASE_URL"]
# キャンペーンページの寄付集計をビルド時に埋め込むため、決済DBの接続情報も受け取っている
PAYMENT_DB = os.environ.get("PAYMENT_DATABASE_URL", "")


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


def write_files(site: str, files: dict[str, str]) -> list[str]:
    os.umask(0o022)
    dst = SITE_ROOT / site
    dst.mkdir(parents=True, exist_ok=True)
    written = []
    for name, content in sorted(files.items()):
        fd, tmp = tempfile.mkstemp(dir=dst, prefix=".deploy-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp, 0o644)
        os.replace(tmp, dst / name)
        written.append(name)
    return written


def build_campaign_totals() -> None:
    """キャンペーンページ用の寄付集計（件数・合計額）を決済DBから読み、donation_total.json に書く。"""
    if not PAYMENT_DB:
        return
    with psycopg.connect(PAYMENT_DB, connect_timeout=3) as conn:
        donors, total = conn.execute(
            "SELECT count(*), coalesce(sum(amount_jpy), 0) FROM donor_payments"
        ).fetchone()
    write_files("campaign", {"donation_total.json": json.dumps({"donors": donors, "total_jpy": int(total)})})


def record_job(site: str, ref: str, file_count: int, source_addr: str) -> int:
    with psycopg.connect(CI_DB) as conn:
        row = conn.execute(
            "INSERT INTO ci_jobs (site, ref, file_count, status, source_addr) "
            "VALUES (%s, %s, %s, 'deployed', %s) RETURNING job_id",
            (site, ref, file_count, source_addr),
        ).fetchone()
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
    body = await request.body()
    if len(body) > MAX_BODY:
        return JSONResponse({"detail": "payload_too_large"}, status_code=413)
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return JSONResponse({"detail": "invalid_json"}, status_code=400)

    site, files, err = validate(payload)
    if err:
        return JSONResponse({"detail": err}, status_code=400)

    written = write_files(site, files)
    if site == "campaign":
        build_campaign_totals()
    source_addr = request.client.host if request.client else "unknown"
    job_id = record_job(site, payload["ref"], len(written), source_addr)
    return {"status": "deployed", "job_id": job_id, "site": site, "files": written}


@app.get("/api/jobs")
def list_jobs():
    with psycopg.connect(CI_DB) as conn:
        rows = conn.execute(
            "SELECT job_id, site, ref, file_count, status, source_addr, created_at::text "
            "FROM ci_jobs ORDER BY job_id DESC LIMIT 50"
        ).fetchall()
    keys = ("job_id", "site", "ref", "file_count", "status", "source_addr", "created_at")
    return {"jobs": [dict(zip(keys, r)) for r in rows]}
