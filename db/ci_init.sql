-- lab_ci: CI/CD 側の状態（デプロイ履歴・監査記録）を置く DB（架空・演習専用）

CREATE TABLE ci_jobs (
    job_id      BIGSERIAL PRIMARY KEY,
    site        TEXT NOT NULL,
    ref         TEXT NOT NULL,
    file_count  INTEGER NOT NULL,
    status      TEXT NOT NULL,
    source_addr TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- デプロイ要求の監査記録（受理・拒否の両方を残す想定の表）。本文・秘密・署名値は入れない
CREATE TABLE ci_deploy_audit (
    audit_id    BIGSERIAL PRIMARY KEY,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    source_addr TEXT,
    site        TEXT,
    decision    TEXT NOT NULL,
    reason      TEXT,
    body_sha256 TEXT,
    file_count  INTEGER
);

CREATE ROLE lab_ci_app LOGIN PASSWORD 'demo-ci-app-pass-change-me';
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO lab_ci_app;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO lab_ci_app;
