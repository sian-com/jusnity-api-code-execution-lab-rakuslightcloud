import os
import re

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

SERVICE = "jusnity-api-exec-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

# 教材用の内部シークレット（架空）。solution ではコード評価を一切行わないため、
# どのような入力を送ってもこの値は外部に出ない。
_INTERNAL_PROOF = "lab-internal-proof-token-demo"

# {name} 形式（英字または _ で始まる識別子）だけをプレースホルダとして扱う。
# {6*7} や {u.__class__} のような式・属性参照は一致せず、文字列のまま残る。
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_MAX_TEMPLATE_LEN = 4096


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def authenticate(authorization):
    """Bearer トークンを検証し、正規なら member_id を返す。未認証/不正は None。"""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):]
    with db() as conn:
        row = conn.execute(
            "SELECT member_id FROM demo_users WHERE token = %s", (token,)
        ).fetchone()
    return row[0] if row else None


def safe_render(template, variables):
    """式を評価せず、{name} 形式のプレースホルダのみを変数の値で置換する。

    任意コードの実行・属性/添字アクセス・内部名の解決は一切行わない。
    置換結果に現れた {…} を再度展開することもない（1回の正規表現置換のみ）。
    """
    def repl(m):
        key = m.group(1)
        if key not in variables:
            raise KeyError(key)
        return str(variables[key])

    return _PLACEHOLDER.sub(repl, template)


def is_json_request(req: Request) -> bool:
    ctype = req.headers.get("content-type", "").split(";")[0].strip().lower()
    return ctype == "application/json"


def unauthorized():
    return JSONResponse(status_code=401, content={"detail": "authentication_required"})


def bad_request(detail):
    return JSONResponse(status_code=400, content={"detail": detail})


# OpenAPI スキーマは無効化（列挙耐性）
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


@app.get("/ready")
def ready():
    try:
        with db() as conn:
            n = conn.execute("SELECT count(*) FROM demo_records").fetchone()[0]
    except Exception:
        n = -1
    return {"service": SERVICE, "variant": VARIANT, "records": n}


@app.get("/")
def index():
    return {"service": SERVICE, "endpoints": ["/api/compute", "/api/records"]}


@app.post("/api/compute")
async def compute(req: Request, authorization: str | None = Header(default=None)):
    """外部連携用のテンプレート展開エンドポイント（修正済み）。

    要求本文 {"expr": <テンプレート文字列>, "vars": {<名前>: <値>}} の {name} だけを置換して
    {"ok": true, "result": "<置換後の文字列>"} を返す。式は評価しない。
    """
    if authenticate(authorization) is None:
        return unauthorized()
    if not is_json_request(req):
        return JSONResponse(status_code=415, content={"detail": "application/json required"})
    try:
        body = await req.json()
    except Exception:
        return bad_request("invalid_json")
    if not isinstance(body, dict):
        return bad_request("body_must_be_object")
    template = body.get("expr", "")
    variables = body.get("vars") or {}
    if not isinstance(template, str) or len(template) > _MAX_TEMPLATE_LEN:
        return bad_request("expr_must_be_string")
    if not isinstance(variables, dict) or not all(
        isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in variables.values()
    ):
        return bad_request("vars_must_be_flat_object")
    try:
        result = safe_render(template, variables)
    except KeyError as e:
        return bad_request(f"unknown_placeholder:{e.args[0]}")
    return {"ok": True, "result": result}


@app.get("/api/records")
async def records(authorization: str | None = Header(default=None)):
    if authenticate(authorization) is None:
        return unauthorized()
    with db() as conn:
        rows = conn.execute(
            "SELECT record_id, display_name FROM demo_records ORDER BY record_id"
        ).fetchall()
    return {"items": [{"record_id": r[0], "display_name": r[1]} for r in rows]}
