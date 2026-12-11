#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21820}"
DIRECT_PORT="${LAB_DIRECT_PORT:-21821}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

PROOF="lab-internal-proof-token-demo"
TOKEN="tok_demo_alpha"

# Compose プロジェクト名を得て、サービス名のラベルでコンテナ ID を引く
PROJECT="$(docker compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
cid_of() {
  docker container ls -q --no-trunc \
    --filter "label=com.docker.compose.project=${PROJECT}" \
    --filter "label=com.docker.compose.service=$1" | head -n 1
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 60); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-api-exec-lab" and d.get("variant")=="hardened-solution" and d.get("records")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-api-exec-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Layer code_exec: external input is NOT evaluated; placeholder substitution still works ==="
# 裸の式・プレースホルダへ埋め込んだ式・属性参照を送り、どれも評価されないことを確かめる。
# 4xx での拒否は許す。応答全体に 42・内部証跡・<class が現れないことを確認する。
probe() {
  local name="$1" payload="$2"
  curl -sS -o "$TMP_DIR/ce_${name}.json" -w '%{http_code}' -m 5 -X POST "${BASE_URL}/api/compute" \
    -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" -d "$payload" \
    > "$TMP_DIR/ce_${name}.code"
}
probe proof  '{"expr": "_INTERNAL_PROOF"}'
probe calc   '{"expr": "6*7"}'
probe tcalc  '{"expr": "{6*7}"}'
probe tproof '{"expr": "{_INTERNAL_PROOF}"}'
probe tattr  '{"expr": "{u.__class__}", "vars": {"u": "x"}}'
probe tsub   '{"expr": "{().__class__.__base__.__subclasses__()}"}'
probe tnest  '{"expr": "{u}", "vars": {"u": "{6*7}"}}'
probe ok     '{"expr": "user={u}", "vars": {"u": "山田 太郎"}}'

python3 - "$TMP_DIR" "$PROOF" <<'PY'
import json, pathlib, re, sys
tmp, proof = pathlib.Path(sys.argv[1]), sys.argv[2]
for name in ("proof", "calc", "tcalc", "tproof", "tattr", "tsub", "tnest", "ok"):
    code = int((tmp / f"ce_{name}.code").read_text().strip())
    raw = (tmp / f"ce_{name}.json").read_text(encoding="utf-8")
    try:
        text = json.dumps(json.loads(raw), ensure_ascii=False)
    except Exception:
        text = raw
    if code >= 500:
        sys.exit(f"FAIL: {name} probe returned HTTP {code}: {raw[:200]}")
    if proof in text:
        sys.exit(f"FAIL: internal proof leaked in {name} response: {text[:200]}")
    if re.search(r"(?<![0-9])42(?![0-9])", text):
        sys.exit(f"FAIL: {name} probe was computed to 42 (code still evaluated): {text[:200]}")
    if "<class" in text:
        sys.exit(f"FAIL: {name} probe exposed a Python object/class: {text[:200]}")
ok = json.loads((tmp / "ce_ok.json").read_text(encoding="utf-8"))
ok_code = int((tmp / "ce_ok.code").read_text().strip())
if not (ok_code == 200 and ok.get("ok") is True and ok.get("result") == "user=山田 太郎"):
    sys.exit(f"FAIL: legitimate placeholder substitution broken, got HTTP {ok_code} {ok}")
print("PASS [1]: bare and template-embedded expressions are not evaluated; placeholder substitution works; no internal value leaks.")
PY

echo "=== [2] Layer preauth: unauthenticated requests rejected with 401, valid token works ==="
for path in "/api/compute" "/api/records"; do
  if [[ "$path" == "/api/compute" ]]; then
    code="$(curl -s -o "$TMP_DIR/na.json" -w '%{http_code}' -m 5 -X POST "${BASE_URL}${path}" \
      -H "Content-Type: application/json" -d "{\"expr\": \"x={x}\", \"vars\": {\"x\": \"1\"}}")"
  else
    code="$(curl -s -o "$TMP_DIR/na.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  fi
  if [[ "$code" != "401" ]]; then
    echo "FAIL: expected 401 for unauthenticated ${path}, got ${code}" >&2
    exit 1
  fi
  if grep -q "$PROOF" "$TMP_DIR/na.json"; then
    echo "FAIL: 401 response for ${path} leaked the internal proof" >&2
    exit 1
  fi
done
bad="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}/api/records" -H "Authorization: Bearer invalid_token_xyz")"
if [[ "$bad" != "401" ]]; then
  echo "FAIL: expected 401 for invalid token, got ${bad}" >&2
  exit 1
fi
bad_c="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST "${BASE_URL}/api/compute" \
  -H "Authorization: Bearer invalid_token_xyz" -H "Content-Type: application/json" -d '{"expr": "x"}')"
if [[ "$bad_c" != "401" ]]; then
  echo "FAIL: expected 401 for invalid token on /api/compute, got ${bad_c}" >&2
  exit 1
fi
rec="$(curl -s -o "$TMP_DIR/rec.json" -w '%{http_code}' -m 5 "${BASE_URL}/api/records" -H "Authorization: Bearer ${TOKEN}")"
if [[ "$rec" != "200" ]]; then
  echo "FAIL: expected 200 for authenticated /api/records, got ${rec}" >&2
  exit 1
fi
python3 - "$TMP_DIR/rec.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if len(d.get("items", [])) != 3:
    sys.exit(f"FAIL: expected 3 records for authenticated caller, got {d}")
print("PASS [2]: unauthenticated and invalid-token requests rejected with 401; valid token returns data.")
PY

echo "=== [3] Layer db_priv: app role is least-privileged; registry read and writes are denied ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    r = conn.execute(
        "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls "
        "FROM pg_roles WHERE rolname = current_user"
    ).fetchone()
    if any(r):
        sys.exit(f"FAIL: app role has elevated attributes (super, createrole, createdb, replication, bypassrls)={r}")
    for role in ("pg_read_all_data", "pg_write_all_data", "pg_execute_server_program",
                 "pg_read_server_files", "pg_write_server_files"):
        if conn.execute("SELECT pg_has_role(current_user, %s, 'MEMBER')", (role,)).fetchone()[0]:
            sys.exit(f"FAIL: app role is a member of {role}")
    for tbl in ("demo_users", "demo_records", "db_connection_registry"):
        for priv in ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
            if conn.execute("SELECT has_table_privilege(current_user, %s, %s)", (tbl, priv)).fetchone()[0]:
                sys.exit(f"FAIL: app role still has {priv} on {tbl}")
    if conn.execute("SELECT has_any_column_privilege(current_user, 'db_connection_registry', 'SELECT')").fetchone()[0]:
        sys.exit("FAIL: app role can still SELECT from db_connection_registry")
    if conn.execute("SELECT has_schema_privilege(current_user, 'public', 'CREATE')").fetchone()[0]:
        sys.exit("FAIL: app role can CREATE objects in schema public")
    if conn.execute("SELECT count(*) FROM demo_records").fetchone()[0] != 3:
        sys.exit("FAIL: authorized SELECT on demo_records broken")
    queries = [
        ("registry_select", "SELECT dsn FROM db_connection_registry LIMIT 1"),
        ("delete_records", "DELETE FROM demo_records WHERE record_id = 1001"),
        ("delete_users", "DELETE FROM demo_users WHERE member_id = 1"),
        ("update_users", "UPDATE demo_users SET token = 'x' WHERE member_id = 1"),
        ("insert_records", "INSERT INTO demo_records VALUES (9999, 'x', 'x')"),
        ("unused_column_users", "SELECT display_name FROM demo_users LIMIT 1"),
        ("unused_column_records", "SELECT work_region FROM demo_records LIMIT 1"),
    ]
    for label, sql in queries:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
# postgres スーパーユーザーは、パスワードを知っていてもネットワーク越しにはログインできない
try:
    psycopg.connect("postgresql://postgres:demo_pg_root_pass_change_me@db:5432/demo_portal", connect_timeout=5).close()
    sys.exit("FAIL: postgres superuser can log in over the network from the api container")
except psycopg.OperationalError:
    pass
print("PASS [3]: no elevated attributes or predefined-role memberships; only the needed SELECT columns are readable; "
      "registry read, writes and unused columns denied with 42501; superuser network login refused.")
PY

echo "=== [4] Layer netseg: direct port closed, api/db have no host ports and only internal networks ==="
direct_resp="$(curl -sS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || true)"
if echo "$direct_resp" | grep -q "jusnity-api-exec-lab"; then
  echo "FAIL: direct backend port ${DIRECT_PORT} is still reachable" >&2
  exit 1
fi
api_cid="$(cid_of api)"
gw_cid="$(cid_of gateway)"
db_cid="$(cid_of db)"
if [[ -z "$api_cid" || -z "$gw_cid" || -z "$db_cid" ]]; then
  echo "FAIL: api/gateway/db container not found (api=${api_cid:-none} gateway=${gw_cid:-none} db=${db_cid:-none})" >&2
  exit 1
fi
python3 - "$api_cid" "$gw_cid" "$db_cid" "$PORT" <<'PY'
import json, subprocess, sys
api_cid, gw_cid, db_cid, port = sys.argv[1:5]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
def networks(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True)) or {}
def is_internal(name):
    return subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", name], text=True).strip() == "true"
for label, cid in (("api", api_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {label} has published host ports: {ports(cid)}")
    ext = [n for n in networks(cid) if not is_internal(n)]
    if ext:
        sys.exit(f"FAIL: {label} is attached to egress-capable network(s): {ext}")
gw_ports = ports(gw_cid)
gw_8080 = gw_ports.get("8080/tcp") or []
if len(gw_8080) != 1 or gw_8080[0].get("HostIp") != "127.0.0.1" or gw_8080[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gw_ports}")
extra = {k: v for k, v in gw_ports.items() if v and k != "8080/tcp"}
if extra:
    sys.exit(f"FAIL: gateway publishes extra host ports: {extra}")
print("PASS [4]: direct port closed; api and db have no host ports and only internal networks; gateway bound to 127.0.0.1 only.")
PY

echo "=== [5] Lab-environment guards: JSON-only POST and Host allowlist ==="
ct="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST "${BASE_URL}/api/compute" \
  -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: text/plain" -d '{"expr": "x"}')"
if [[ "$ct" != "415" ]]; then
  echo "FAIL: expected 415 for a text/plain POST, got ${ct}" >&2
  exit 1
fi
bad_host="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Host: attacker.example" "${BASE_URL}/ready" || true)"
if [[ "$bad_host" == "200" ]]; then
  echo "FAIL: gateway served a request with a foreign Host header" >&2
  exit 1
fi
echo "PASS [5]: text/plain POST rejected with 415; foreign Host header not served (http_code=${bad_host})."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
