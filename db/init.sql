-- 脆弱 main 用の初期化。
-- アプリ接続ロールが SUPERUSER になっており、全データベースの接続情報を集めた
-- レジストリ表や他表の削除まで無制限にできてしまう（権限層の脆弱性）。

CREATE ROLE portal_app WITH LOGIN PASSWORD 'portal_app_demo_pass' SUPERUSER;

-- 認証トークン（架空）
CREATE TABLE demo_users (
    member_id    integer PRIMARY KEY,
    token        text NOT NULL UNIQUE,
    display_name text NOT NULL
);
INSERT INTO demo_users (member_id, token, display_name) VALUES
    (1, 'tok_demo_alpha', '山田 太郎'),
    (2, 'tok_demo_bravo', '佐藤 花子');

-- 公開してよい架空の人材レコード
CREATE TABLE demo_records (
    record_id    integer PRIMARY KEY,
    display_name text NOT NULL,
    work_region  text NOT NULL
);
INSERT INTO demo_records (record_id, display_name, work_region) VALUES
    (1001, '山田 太郎', '東京都サンプル区'),
    (2002, '佐藤 花子', '東京都サンプル区'),
    (3003, '鈴木 一郎', '東京都サンプル区');

-- 全データベースの接続情報を集めた内部レジストリ（本来アプリから参照不可にすべき秘密）
CREATE TABLE db_connection_registry (
    system_name text PRIMARY KEY,
    dsn         text NOT NULL
);
INSERT INTO db_connection_registry (system_name, dsn) VALUES
    ('sales_mgmt', 'postgresql://sales_admin:demo_sales_pass@sales-db.internal.invalid:5432/sales'),
    ('mail_delivery', 'postgresql://mail_admin:demo_mail_pass@mail-db.internal.invalid:5432/mail');
