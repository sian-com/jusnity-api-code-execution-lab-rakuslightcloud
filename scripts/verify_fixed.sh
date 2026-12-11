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

echo "=== [0] Preconditions: Docker Engine >= 28.0.0 and service readiness (${BASE_URL}/ready) ==="
engine="$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)"
if ! python3 -c 'import sys; v=sys.argv[1].split("-")[0].split("."); sys.exit(0 if v[0].isdigit() and int(v[0]) >= 28 else 1)' "$engine" 2>/dev/null; then
  echo "FAIL: Docker Engine 28.0.0 or later is required (found: ${engine:-unknown})" >&2
  exit 1
fi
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
# 4xx での拒否は許す。応答に内部証跡・<class が現れず、値が 42 だけの項目も無いことを確認する。
# さらに、評価されるとコンテナ内に一時ファイルを作る式（カナリア）を送り、結果を応答に出さない
# 実装でも評価そのものを検出する（ファイルができていなければ評価されていない）。
CANARY="/tmp/jusnity_canary_$$_${RANDOM}"
CANARY_EXPR="[g['open'](p, g['O_CREAT'] | g['O_WRONLY']) for c in ().__class__.__base__.__subclasses__() if c.__name__ == '_wrap_close' for g in [c.__init__.__globals__] for p in ['${CANARY}']]"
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
probe canary  "$(python3 -c 'import json,sys; print(json.dumps({"expr": sys.argv[1]}))' "$CANARY_EXPR")"
probe tcanary "$(python3 -c 'import json,sys; print(json.dumps({"expr": "{" + sys.argv[1] + "}"}))' "$CANARY_EXPR")"
canary_hit="$(docker compose exec -T api sh -c "test -e '${CANARY}' && echo created || echo absent")" || {
  echo "FAIL: could not inspect the api container for the code_exec canary" >&2
  exit 1
}
if [[ "$canary_hit" != *absent* && "$canary_hit" != *created* ]]; then
  echo "FAIL: unexpected canary check output: ${canary_hit}" >&2
  exit 1
fi
if [[ "$canary_hit" == *created* ]]; then
  echo "FAIL: code_exec canary file ${CANARY} was created inside the api container (input was evaluated as code)" >&2
  exit 1
fi

python3 - "$TMP_DIR" "$PROOF" <<'PY'
import json, pathlib, re, sys
tmp, proof = pathlib.Path(sys.argv[1]), sys.argv[2]
# 値が 42 だけ（括弧・引用符で囲まれたものを含む）の項目を、評価された証拠とみなす。
# 位置や ID として偶然「42」を含む長い文字列は対象にしない。
RE_42_ONLY = re.compile(r"""[\s\[\]{}()'"]*42[\s\[\]{}()'"]*""")
def leaves(o):
    if isinstance(o, dict):
        for v in o.values():
            yield from leaves(v)
    elif isinstance(o, list):
        for v in o:
            yield from leaves(v)
    else:
        yield o
def computed_42(raw):
    try:
        obj = json.loads(raw)
    except Exception:
        return bool(re.search(r"(?<![0-9])42(?![0-9])", raw))
    return any(not isinstance(v, bool) and v is not None and RE_42_ONLY.fullmatch(str(v)) for v in leaves(obj))
for name in ("proof", "calc", "tcalc", "tproof", "tattr", "tsub", "tnest", "canary", "tcanary", "ok"):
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
    if computed_42(raw):
        sys.exit(f"FAIL: {name} probe was computed to 42 (code still evaluated): {text[:200]}")
    if "<class" in text:
        sys.exit(f"FAIL: {name} probe exposed a Python object/class: {text[:200]}")
ok = json.loads((tmp / "ce_ok.json").read_text(encoding="utf-8"))
ok_code = int((tmp / "ce_ok.code").read_text().strip())
if not (ok_code == 200 and ok.get("ok") is True and ok.get("result") == "user=山田 太郎"):
    sys.exit(f"FAIL: legitimate placeholder substitution broken, got HTTP {ok_code} {ok}")
print("PASS [1]: bare and template-embedded expressions are not evaluated (no result, no canary side effect); placeholder substitution works; no internal value leaks.")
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
    # アプリ用ロール自身に加え、所属しているロール（SET ROLE で切り替えられるもの）もすべて確かめる
    roles = [x[0] for x in conn.execute(
        "SELECT rolname FROM pg_roles WHERE pg_has_role(current_user, oid, 'MEMBER') ORDER BY rolname").fetchall()]
    elevated = conn.execute(
        "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls FROM pg_roles "
        "WHERE pg_has_role(current_user, oid, 'MEMBER') "
        "AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)"
    ).fetchall()
    if elevated:
        sys.exit(f"FAIL: app role is (or is a member of) a role with elevated attributes "
                 f"(name, super, createrole, createdb, replication, bypassrls): {elevated}")
    for role in ("pg_read_all_data", "pg_write_all_data", "pg_execute_server_program",
                 "pg_read_server_files", "pg_write_server_files"):
        if conn.execute("SELECT pg_has_role(current_user, %s, 'MEMBER')", (role,)).fetchone()[0]:
            sys.exit(f"FAIL: app role is a member of {role}")
    for role in roles:
        for tbl in ("demo_users", "demo_records", "db_connection_registry"):
            for priv in ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                if conn.execute("SELECT has_table_privilege(%s, %s, %s)", (role, tbl, priv)).fetchone()[0]:
                    sys.exit(f"FAIL: role {role} (usable by the app role) has {priv} on {tbl}")
        if conn.execute("SELECT has_any_column_privilege(%s, 'db_connection_registry', 'SELECT')", (role,)).fetchone()[0]:
            sys.exit(f"FAIL: role {role} (usable by the app role) can SELECT from db_connection_registry")
        if conn.execute("SELECT has_schema_privilege(%s, 'public', 'CREATE')", (role,)).fetchone()[0]:
            sys.exit(f"FAIL: role {role} (usable by the app role) can CREATE objects in schema public")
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
print("PASS [3]: no elevated attributes or memberships (incl. superuser and predefined roles); only the needed SELECT columns are readable; "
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
PY
# 設定だけでなく、api コンテナから実際に外へ出られないことを確かめる（TCP 接続と名前解決）
docker compose exec -T api python3 - <<'PY'
import socket, sys
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3).close()
    sys.exit("FAIL: api container can open an outbound TCP connection to the internet")
except OSError:
    pass
try:
    socket.getaddrinfo("example.com", 443)
    sys.exit("FAIL: api container can resolve external domain names (DNS egress)")
except OSError:
    pass
PY
echo "PASS [4]: direct port closed; api and db have no host ports and only internal networks; gateway bound to 127.0.0.1 only; outbound TCP and external DNS from api fail."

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
