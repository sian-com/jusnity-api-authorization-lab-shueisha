-- Jusnity API authorization lab (main: vulnerable)
-- すべて教材用の架空データです。実在の人物・組織・サービスとは関係ありません。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_users (
    user_id       serial PRIMARY KEY,
    email         text NOT NULL,
    password_hash text NOT NULL,
    display_name  text NOT NULL,
    role          text NOT NULL CHECK (role IN ('member', 'editor', 'admin')),
    created_via   text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX lab_users_email_lower ON lab_users (lower(email));

CREATE TABLE lab_sessions (
    session_hash text PRIMARY KEY,
    user_id      integer NOT NULL REFERENCES lab_users (user_id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);

-- 役割ごとの権限の表（CMS の「役割と権限」の設定に当たる教材用の表）
CREATE TABLE role_permissions (
    role       text NOT NULL,
    permission text NOT NULL,
    PRIMARY KEY (role, permission)
);

-- 外部連携用の API トークン
-- 教材用の欠陥（層1）：トークンの値をそのまま保存している
CREATE TABLE lab_api_tokens (
    token_id    serial PRIMARY KEY,
    name        text NOT NULL,
    token_value text NOT NULL UNIQUE,
    scope       text NOT NULL,
    created_by  integer REFERENCES lab_users (user_id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz
);

-- 書き手（クリエイター）の登録情報。編集部が入力したものと、自己登録で作られたものがある
CREATE TABLE creator_profiles (
    profile_id    serial PRIMARY KEY,
    owner_user_id integer REFERENCES lab_users (user_id) ON DELETE SET NULL,
    full_name     text NOT NULL,
    email         text NOT NULL,
    address       text,
    phone         text,
    birth_date    date,
    occupation    text,
    sns_handle    text,
    skin_type     text,
    media_label   text,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE lab_articles (
    article_id serial PRIMARY KEY,
    title      text NOT NULL,
    summary    text NOT NULL
);

-- 監査の記録（main ではアプリが何も書き込まない）
CREATE TABLE audit_events (
    event_id       bigserial PRIMARY KEY,
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    actor_kind     text NOT NULL,
    actor_ref      text,
    action         text NOT NULL,
    target         text,
    outcome        text NOT NULL,
    returned_count integer
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_app;

-- 管理者と編集者（パスワードは README のデモ値。PBKDF2-SHA256 で保存）
INSERT INTO lab_users (email, password_hash, display_name, role, created_via) VALUES
    ('admin@example.com',
     'pbkdf2_sha256$120000$a1d3c0de5a170001$926e36a192f0b4bd0b01bca72d2e0cecde30516116ae033eef9839486ff471a5',
     '管理者（デモ）', 'admin', 'seed'),
    ('editor@example.com',
     'pbkdf2_sha256$120000$ed17025a5a170002$84bd428f5eaf07c319584cc2bd714cd76fd83c18bdc2be728d2f65434f876b1b',
     '編集者（デモ）', 'editor', 'seed');

-- 役割と権限
-- 教材用の欠陥（層3）：自己登録でだれでも作れる member に members.read（全員の登録情報の閲覧）が付いている
INSERT INTO role_permissions (role, permission) VALUES
    ('member', 'profile.read_own'),
    ('member', 'articles.read'),
    ('member', 'members.read'),
    ('editor', 'profile.read_own'),
    ('editor', 'articles.read'),
    ('editor', 'members.read'),
    ('admin',  'profile.read_own'),
    ('admin',  'articles.read'),
    ('admin',  'members.read'),
    ('admin',  'users.manage'),
    ('admin',  'tokens.manage');

-- 外部連携用のトークン（教材用の固定のデモ値。scope は full-access）
INSERT INTO lab_api_tokens (name, token_value, scope, created_by) VALUES
    ('integration-sync', 'labtok_2f9c4e7a1b6d8053c4e1a9f7b2d6c8e0a5f3b1d7e9c2a4f6', 'full-access', 1);

INSERT INTO creator_profiles (full_name, email, address, phone, birth_date, occupation, sns_handle, skin_type, media_label) VALUES
    ('山田 太郎', 'taro.yamada@example.com',   '東京都サンプル区1-1-1', '090-0000-0011', '1990-04-01', '会社員',   '@demo_taro',   '普通肌', 'demo-magazine-a'),
    ('佐藤 花子', 'hanako.sato@example.com',   '東京都サンプル区2-2-2', '090-0000-0012', '1992-08-15', '看護師',   '@demo_hanako', '乾燥肌', 'demo-magazine-a'),
    ('鈴木 一郎', 'ichiro.suzuki@example.com', '東京都サンプル区3-3-3', '090-0000-0013', '1988-01-20', '自営業',   '@demo_ichiro', '脂性肌', 'demo-magazine-b'),
    ('伊藤 美咲', 'misaki.ito@example.com',    '東京都サンプル区4-4-4', '090-0000-0014', '1995-11-03', '学生',     '@demo_misaki', '混合肌', 'demo-magazine-b'),
    ('渡辺 健太', 'kenta.watanabe@example.com', '東京都サンプル区5-5-5', '090-0000-0015', '1985-06-30', '公務員',   '@demo_kenta',  '普通肌', 'demo-magazine-c'),
    ('中村 彩',   'aya.nakamura@example.com',  '東京都サンプル区6-6-6', '090-0000-0016', '1998-02-14', 'デザイナー', '@demo_aya',  '敏感肌', 'demo-magazine-c');

INSERT INTO lab_articles (title, summary) VALUES
    ('春のスキンケア特集（デモ）', '教材用の架空の記事です。'),
    ('撮影会のお知らせ（デモ）', '教材用の架空の記事です。'),
    ('読者イベントの報告（デモ）', '教材用の架空の記事です。');
