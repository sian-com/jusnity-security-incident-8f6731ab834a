#!/usr/bin/env bash
# solution（多層修正済み）の4層を1層ずつ独立に検証する。どの層の修正を戻しても失敗する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24020}"
CI_PORT="${LAB_CI_PORT:-24021}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-ci-deploy-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" and d.get("ci_db") is True else 1)' "$SERVICE_ID" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T cidb psql -U postgres -d lab_ci -t -A -c "SELECT coalesce(max(audit_id), 0) FROM ci_deploy_audit;")"
case "$start_max_id" in
  ''|*[!0-9]*) echo "ERROR: could not read ci_deploy_audit max id (got '${start_max_id}')" >&2; exit 1 ;;
esac

RUN_ID="v$(date +%s)$$"

echo "=== [1] Layer 1: webhook signature is verified (unsigned / malformed / wrong key / tampered rejected, valid accepted) ==="
docker compose exec -T ci python3 - "$RUN_ID" > "$TMP_DIR/probe.json" <<'PY'
import hashlib, hmac, json, os, sys, urllib.error, urllib.request

run_id = sys.argv[1]
secret = os.environ["LAB_CI_WEBHOOK_SECRET"].encode()
URL = "http://127.0.0.1:8000/hooks/deploy"

def body(name, marker):
    return json.dumps({
        "repository": "lab/campaign-site",
        "ref": "refs/heads/main",
        "site": "campaign",
        "files": {name: f"<p>{marker}</p>"},
    }).encode()

def sign(b, key=secret):
    return "sha256=" + hmac.new(key, b, hashlib.sha256).hexdigest()

def post(b, sig):
    req = urllib.request.Request(URL, data=b, method="POST", headers={"Content-Type": "application/json"})
    if sig is not None:
        req.add_header("X-Lab-Signature-256", sig)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

cases = []
def run(label, b, sig, marker, fname):
    st, text = post(b, sig)
    cases.append({"label": label, "status": st, "body": text[:300], "marker": marker, "file": fname,
                  "sha256": hashlib.sha256(b).hexdigest(), "sig": sig or ""})

for label in ("unsigned", "malformed", "wrong_key", "tampered", "valid", "bad_name"):
    marker = f"{run_id}-{label}"
    fname = f"probe-{marker}.html" if label != "bad_name" else "../escape.html"
    b = body(fname, marker)
    if label == "unsigned":
        sig = None
    elif label == "malformed":
        sig = "sha256=not-a-hex-digest"
    elif label == "wrong_key":
        sig = sign(b, b"not-the-shared-secret")
    elif label == "tampered":
        sig = sign(body(fname, marker + "-original"))
    else:
        sig = sign(b)
    run(label, b, sig, marker, fname)

print(json.dumps(cases, ensure_ascii=False))
PY

python3 - "$TMP_DIR/probe.json" "$BASE_URL" <<'PY'
import json, pathlib, sys, urllib.error, urllib.request

cases = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip().splitlines()[-1])
base = sys.argv[2]
by = {c["label"]: c for c in cases}
if sorted(by) != sorted(["unsigned", "malformed", "wrong_key", "tampered", "valid", "bad_name"]):
    sys.exit(f"FAIL: probe returned unexpected cases {sorted(by)}")

def get(path):
    try:
        with urllib.request.urlopen(base + path, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

for label in ("unsigned", "malformed", "wrong_key", "tampered"):
    c = by[label]
    if c["status"] != 401 or json.loads(c["body"]) != {"detail": "invalid_signature"}:
        sys.exit(f"FAIL: {label} deploy expected 401 invalid_signature, got {c['status']} {c['body']}")
    st, text = get(f"/campaign/{c['file']}")
    if st != 404 or c["marker"] in text:
        sys.exit(f"FAIL: {label} deploy file is served (status {st})")

v = by["valid"]
vd = json.loads(v["body"]) if v["status"] == 200 else {}
if v["status"] != 200 or vd.get("status") != "deployed" or vd.get("files") != [v["file"]]:
    sys.exit(f"FAIL: correctly signed deploy expected 200 deployed, got {v['status']} {v['body']}")
st, text = get(f"/campaign/{v['file']}")
if st != 200 or v["marker"] not in text:
    sys.exit(f"FAIL: correctly signed deploy is not served via gateway (status {st})")

bn = by["bad_name"]
if bn["status"] != 400 or json.loads(bn["body"]) != {"detail": "invalid_file_name"}:
    sys.exit(f"FAIL: signed deploy with '../' file name expected 400 invalid_file_name, got {bn['status']} {bn['body']}")

st, text = get("/campaign/")
if st != 200 or 'name="lab-site" content="campaign"' not in text:
    sys.exit(f"FAIL: campaign index page changed or missing (status {st})")
print("PASS [1]: 4 bad signatures -> 401 with nothing deployed; valid signature -> 200 and served; '../' name -> 400.")
PY

echo "=== [2] Layer 2: CI admin API / webhook are not reachable from the public entrance or a host port ==="
for spec in "GET:/ci/api/jobs" "GET:/ci/ready" "POST:/ci/hooks/deploy"; do
  method="${spec%%:*}"
  path="${spec#*:}"
  if [[ "$method" == "POST" ]]; then
    code="$(curl -s -o "$TMP_DIR/gw_ci.txt" -w '%{http_code}' -m 5 -X POST -H 'Content-Type: application/json' --data-binary '{}' "${BASE_URL}${path}")"
  else
    code="$(curl -s -o "$TMP_DIR/gw_ci.txt" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  fi
  if [[ "$code" != "404" ]]; then
    echo "FAIL: expected 404 for ${method} ${path} via gateway, got ${code}" >&2
    exit 1
  fi
  if grep -q -e "$SERVICE_ID" -e '"jobs"' -e 'invalid_signature' "$TMP_DIR/gw_ci.txt"; then
    echo "FAIL: ${method} ${path} via gateway returned CI content" >&2
    exit 1
  fi
done

set +e
direct_body="$(curl -sS -m 3 "http://127.0.0.1:${CI_PORT}/ready" 2>/dev/null)"
direct_rc=$?
set -e
if [[ "$direct_rc" -eq 0 ]] && [[ "$direct_body" == *"$SERVICE_ID"* ]]; then
  echo "FAIL: lab CI service is still reachable directly on host port ${CI_PORT}" >&2
  exit 1
fi

ci_cid="$(docker compose ps -q ci)"
cidb_cid="$(docker compose ps -q cidb)"
paydb_cid="$(docker compose ps -q paydb)"
gw_cid="$(docker compose ps -q gateway)"
for cid in "$ci_cid" "$cidb_cid" "$paydb_cid" "$gw_cid"; do
  if [[ -z "$cid" ]]; then
    echo "FAIL: a lab container is not running (ci/cidb/paydb/gateway)" >&2
    exit 1
  fi
done

python3 - "$ci_cid" "$cidb_cid" "$paydb_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

ci, cidb, paydb, gw, port = sys.argv[1:6]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True))

for label, cid in (("ci", ci), ("cidb", cidb), ("paydb", paydb)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {label} has published host ports: {ports(cid)}")
gp = ports(gw)
published = {k: v for k, v in gp.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not exactly 127.0.0.1:{port}->8080: {gp}")
PY

top_html="$(curl -fsS -m 5 "${BASE_URL}/")"
case "$top_html" in
  *'name="lab-site" content="www"'*) ;;
  *) echo "FAIL: public top page is not served" >&2; exit 1 ;;
esac

pid1_uid="$(docker compose exec -T ci python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
case "$pid1_uid" in
  ''|0|*[!0-9]*) echo "FAIL: ci PID 1 runs as root or uid unreadable (uid='${pid1_uid}')" >&2; exit 1 ;;
esac
echo "PASS [2]: /ci/* -> 404 via gateway, CI port ${CI_PORT} not serving lab (rc=${direct_rc}), only gateway 127.0.0.1:${PORT} published, CI runs as uid ${pid1_uid}."

echo "=== [3] Layer 3: payment DB is separated from CI (no credentials, no route) ==="
sep_out="$(docker compose exec -T ci python3 - <<'PY'
import json, os, socket

values = "\n".join(os.environ.values())
env_has = ("PAYMENT_DATABASE_URL" in os.environ) or ("demo-pay-pass-change-me" in values) or ("@paydb" in values)
try:
    socket.getaddrinfo("paydb", 5432)
    dns = "resolved"
except socket.gaierror:
    dns = "dns_fail"
try:
    s = socket.create_connection(("paydb", 5432), timeout=3)
    s.close()
    tcp = "connected"
except socket.gaierror:
    tcp = "dns_fail"
except OSError as e:
    tcp = "oserror:" + type(e).__name__
print(json.dumps({"env_has_payment": env_has, "dns": dns, "tcp": tcp}))
PY
)"
python3 - "$sep_out" "$ci_cid" "$gw_cid" "$paydb_cid" <<'PY'
import json, subprocess, sys

d = json.loads(sys.argv[1].strip().splitlines()[-1])
if d.get("env_has_payment") is not False:
    sys.exit(f"FAIL: CI environment still carries payment DB credentials: {d}")
if d.get("dns") != "dns_fail" or d.get("tcp") == "connected":
    sys.exit(f"FAIL: CI container can still resolve/reach paydb: {d}")

def nets(cid):
    return set(json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True)))
ci_n, gw_n, pay_n = (nets(c) for c in sys.argv[2:5])
if not pay_n or pay_n & (ci_n | gw_n):
    sys.exit(f"FAIL: paydb shares a network with ci/gateway: paydb={pay_n} ci={ci_n} gateway={gw_n}")
print(f"PASS [3a]: CI env has no payment credentials, paydb unresolvable from CI, networks disjoint (paydb={sorted(pay_n)}).")
PY

pay_count="$(docker compose exec -T paydb psql -U postgres -d lab_payment -t -A -c "SELECT count(*) FROM donor_payments;")"
if [[ "$pay_count" != "3" ]]; then
  echo "FAIL: paydb positive control expected 3 rows, got '${pay_count}'" >&2
  exit 1
fi
echo "PASS [3b]: paydb itself is running with ${pay_count} fictitious rows (positive control)."

echo "=== [4] Layer 4: every deploy request in this run is audited 1-to-1 without body / secret / signature ==="
docker compose exec -T cidb psql -U postgres -d lab_ci -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT source_addr, site, decision, reason, body_sha256, file_count FROM ci_deploy_audit WHERE audit_id > ${start_max_id} ORDER BY audit_id) t;" \
  > "$TMP_DIR/audit.json"

python3 - "$TMP_DIR/audit.json" "$TMP_DIR/probe.json" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
cases = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").strip().splitlines()[-1])
by = {c["label"]: c for c in cases}

expected = [
    (None, "rejected_signature", "invalid_signature", by["unsigned"]["sha256"], None),
    (None, "rejected_signature", "invalid_signature", by["malformed"]["sha256"], None),
    (None, "rejected_signature", "invalid_signature", by["wrong_key"]["sha256"], None),
    (None, "rejected_signature", "invalid_signature", by["tampered"]["sha256"], None),
    ("campaign", "accepted", "deployed", by["valid"]["sha256"], 1),
    ("campaign", "rejected_invalid", "invalid_file_name", by["bad_name"]["sha256"], None),
]
actual = [(r["site"], r["decision"], r["reason"], r["body_sha256"], r["file_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if any(not r.get("source_addr") for r in rows):
    sys.exit("FAIL: audit rows missing source_addr")

leaks = ["demo-webhook-secret-change-me", "<p>"] + [c["marker"] for c in cases] + [c["sig"] for c in cases if c["sig"]]
for s in leaks:
    if s in raw:
        sys.exit(f"FAIL: audit log contains body/secret/signature material: {s[:40]}")
print(f"PASS [4a]: {len(actual)} deploy requests audited 1-to-1 (4 rejected_signature, 1 accepted, 1 rejected_invalid); 0 gateway /ci/ requests reached CI.")
PY

docker compose exec -T ci python3 - <<'PY'
import os, sys, psycopg

with psycopg.connect(os.environ["CI_DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: CI DB role is superuser")
    for label, sql in (
        ("audit_delete", "DELETE FROM ci_deploy_audit"),
        ("audit_update", "UPDATE ci_deploy_audit SET decision = 'accepted'"),
        ("audit_select", "SELECT * FROM ci_deploy_audit LIMIT 1"),
        ("jobs_delete", "DELETE FROM ci_jobs"),
    ):
        try:
            with conn.transaction():
                conn.execute(sql)
                raise RuntimeError("no_error")
        except RuntimeError:
            sys.exit(f"FAIL: {label} unexpectedly succeeded as the CI app role")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={e.sqlstate}")
print("PASS [4b]: CI app role is not superuser; audit DELETE/UPDATE/SELECT and job DELETE denied with 42501.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
