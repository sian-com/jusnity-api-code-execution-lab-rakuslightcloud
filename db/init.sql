-- solution 用の初期化。
-- アプリ接続ロールは非スーパーユーザーで、動作に必要な最小権限（SELECT）のみを持つ。
-- 全DB接続情報レジストリの参照や他表の削除は権限で拒否される。

CREATE ROLE portal_app WITH LOGIN PASSWORD 'portal_app_demo_pass'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

CREATE TABLE demo_users (
    member_id    integer PRIMARY KEY,
    token        text NOT NULL UNIQUE,
    display_name text NOT NULL
);
INSERT INTO demo_users (member_id, token, display_name) VALUES
    (1, 'tok_demo_alpha', '山田 太郎'),
    (2, 'tok_demo_bravo', '佐藤 花子');

CREATE TABLE demo_records (
    record_id    integer PRIMARY KEY,
    display_name text NOT NULL,
    work_region  text NOT NULL
);
INSERT INTO demo_records (record_id, display_name, work_region) VALUES
    (1001, '山田 太郎', '東京都サンプル区'),
    (2002, '佐藤 花子', '東京都サンプル区'),
    (3003, '鈴木 一郎', '東京都サンプル区');

CREATE TABLE db_connection_registry (
    system_name text PRIMARY KEY,
    dsn         text NOT NULL
);
INSERT INTO db_connection_registry (system_name, dsn) VALUES
    ('sales_mgmt', 'postgresql://sales_admin:demo_sales_pass@sales-db.internal.invalid:5432/sales'),
    ('mail_delivery', 'postgresql://mail_admin:demo_mail_pass@mail-db.internal.invalid:5432/mail');

-- 既定の PUBLIC 権限を整理し、アプリロールには必要な SELECT だけを明示的に付与する。
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE demo_portal FROM PUBLIC;
GRANT CONNECT ON DATABASE demo_portal TO portal_app;
GRANT USAGE ON SCHEMA public TO portal_app;
-- アプリが実際に読む列だけを許可する（列単位の SELECT）。
--   demo_users   : トークン照合に使う member_id・token（display_name は読ませない）
--   demo_records : 一覧に出す record_id・display_name（work_region は読ませない）
GRANT SELECT (member_id, token) ON demo_users TO portal_app;
GRANT SELECT (record_id, display_name) ON demo_records TO portal_app;
-- INSERT・UPDATE・DELETE・TRUNCATE・REFERENCES・TRIGGER は一切付与しない。
-- db_connection_registry には一切の権限を付与しない（参照不可）。
