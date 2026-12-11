-- lab_ci: CI/CD 側の状態（デプロイ履歴・監査記録）を置く DB（架空・演習専用）— 修正版

CREATE TABLE ci_jobs (
    job_id      BIGSERIAL PRIMARY KEY,
    site        TEXT NOT NULL,
    ref         TEXT NOT NULL,
    file_count  INTEGER NOT NULL,
    status      TEXT NOT NULL,
    source_addr TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- デプロイ要求の監査記録（受理・拒否の両方を残す）。本文・秘密・署名値は入れない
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

REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE ROLE lab_ci_app LOGIN PASSWORD 'demo-ci-app-pass-change-me' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT USAGE ON SCHEMA public TO lab_ci_app;
-- デプロイ履歴は追加と参照だけ
GRANT SELECT, INSERT ON ci_jobs TO lab_ci_app;
GRANT USAGE ON SEQUENCE ci_jobs_job_id_seq TO lab_ci_app;
-- 監査記録は追記だけ（読み取り・書き換え・削除はさせない）
GRANT INSERT ON ci_deploy_audit TO lab_ci_app;
GRANT USAGE ON SEQUENCE ci_deploy_audit_audit_id_seq TO lab_ci_app;
