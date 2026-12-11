import os

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

SERVICE = "jusnity-api-exec-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

# 教材用の内部シークレット（架空）。
# コード実行（CWE-94）が成立すると、外部から届いた式を通じてこの値まで読み出せてしまう。
# これは「外部から送られたデータをプログラムとして実行されるおそれ」を可視化するための証跡であり、
# 実在のシステムの内部値ではない。
_INTERNAL_PROOF = "lab-internal-proof-token-demo"


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


app = FastAPI(title="demo-portal-api")  # 脆弱 main では OpenAPI スキーマも公開したまま

# 演習環境の安全策（教材の論点とは別）：Host ヘッダーを localhost / 127.0.0.1 に限定し、
# 外部サイトからの DNS rebinding で直通ポートを叩かれないようにする。
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


def is_json_request(req: Request) -> bool:
    """演習環境の安全策：Content-Type が application/json の要求だけを受け付ける。

    ブラウザは application/json の POST を事前確認（preflight）なしに他オリジンへ送れないため、
    起動中に外部サイトを閲覧しても、そのサイトから /api/compute を叩かれにくくなる。
    """
    ctype = req.headers.get("content-type", "").split(";")[0].strip().lower()
    return ctype == "application/json"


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
async def compute(req: Request):
    """外部連携用のテンプレート展開エンドポイント（教材）。

    本来の仕様（修正後も保つべき正常系）:
      - 要求本文は JSON の {"expr": <テンプレート文字列>, "vars": {<名前>: <値>}}。
      - expr の中の {name} 形式のプレースホルダだけを vars の値で置き換えた文字列を
        {"ok": true, "result": "<置換後の文字列>"} で返す。
        例: {"expr": "user={u}", "vars": {"u": "山田 太郎"}} -> {"ok": true, "result": "user=山田 太郎"}
      - 式・属性参照・添字・関数呼び出しは評価しない（"6*7" や "{6*7}" は計算しない）。

    脆弱性（本 main ブランチ）:
      - 認証を一切要求しない（認証前に到達できる処理）。
      - 受け取った expr を eval でそのまま評価・実行してしまう（CWE-94 に当たる構造）。
        式からモジュール内の内部値 _INTERNAL_PROOF にも到達できる。
    """
    if not is_json_request(req):
        return JSONResponse(status_code=415, content={"detail": "application/json required"})
    body = await req.json()
    expr = body.get("expr", "")
    ns = {"_INTERNAL_PROOF": _INTERNAL_PROOF}
    ns.update(body.get("vars") or {})
    try:
        result = eval(expr, {"__builtins__": {}}, ns)  # noqa: S307  教材用の意図的な脆弱性
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    return {"ok": True, "result": str(result)}


@app.get("/api/records")
async def records():
    # 認証チェックなし（教材）
    with db() as conn:
        rows = conn.execute(
            "SELECT record_id, display_name FROM demo_records ORDER BY record_id"
        ).fetchall()
    return {"items": [{"record_id": r[0], "display_name": r[1]} for r in rows]}
