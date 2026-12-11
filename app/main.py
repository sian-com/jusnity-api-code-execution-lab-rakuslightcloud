import os

import psycopg
from fastapi import FastAPI, Request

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
    """外部連携用の計算エンドポイント（教材）。

    脆弱性（本 main ブランチ）:
      - 認証を一切要求しない（認証前に到達できる処理）。
      - 受け取った expr を eval でそのまま評価・実行してしまう（CWE-94 に当たる構造）。
        式からモジュール内の内部値 _INTERNAL_PROOF にも到達できる。
    """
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
