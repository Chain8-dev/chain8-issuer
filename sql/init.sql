-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Issuer
-- SPDX-License-Identifier: Apache-2.0

-- Chain8:Issuer - schema `issuer`: funding requests, redemption claims,
-- payout evidence, mint receipts and daily limits.

CREATE SCHEMA IF NOT EXISTS issuer;

CREATE TABLE IF NOT EXISTS issuer.requests (
    env_id          UUID NOT NULL,
    request_id      UUID NOT NULL,
    idempotency_key TEXT NOT NULL,
    payload_digest  BYTEA NOT NULL CHECK (octet_length(payload_digest) = 32),
    kind            TEXT NOT NULL CHECK (kind IN ('mint', 'redemption')),
    asset_id        BIGINT NOT NULL,
    actor_id        BIGINT NOT NULL,
    payload         JSONB NOT NULL,
    state           TEXT NOT NULL DEFAULT 'accepted',
    error_code      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, request_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_issuer_requests_idempotency
    ON issuer.requests (env_id, kind, idempotency_key);

CREATE TABLE IF NOT EXISTS issuer.claims (
    env_id          UUID NOT NULL,
    claim_id        BIGINT NOT NULL,
    request_id      UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    holder_id       BIGINT NOT NULL,
    environment_no  BIGINT NOT NULL,
    reference       BIGINT NOT NULL,
    source          BIGINT NOT NULL,
    beneficiary     BIGINT NOT NULL,
    currency        TEXT NOT NULL CHECK (char_length(currency) >= 3 AND currency = upper(currency)),
    payout_basis    TEXT NOT NULL DEFAULT 'par'
                    CHECK (payout_basis IN ('par', 'nav', 'in_kind', 'none')),
    minor           BIGINT NOT NULL CHECK (minor > 0),
    fee             BIGINT NOT NULL DEFAULT 0 CHECK (fee >= 0),
    due_day         DATE NOT NULL,
    burn_height     BIGINT,
    payout_ref      BIGINT,
    phase           TEXT NOT NULL DEFAULT 'requested'
                    CHECK (phase IN ('requested', 'ready', 'reconciling', 'settled')),
    settlement_ref  BIGINT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, claim_id)
);
CREATE INDEX IF NOT EXISTS idx_issuer_claims_phase ON issuer.claims (env_id, phase);

CREATE TABLE IF NOT EXISTS issuer.payouts (
    env_id          UUID NOT NULL,
    payout_id       UUID NOT NULL,
    claim_id        BIGINT NOT NULL,
    scheme          TEXT NOT NULL,
    transfer_id     UUID,
    posting_id      UUID,
    amount          TEXT NOT NULL,
    currency        TEXT NOT NULL CHECK (char_length(currency) >= 3 AND currency = upper(currency)),
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'posted', 'failed', 'cleared')),
    error_message   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, payout_id)
);
CREATE INDEX IF NOT EXISTS idx_issuer_payouts_claim ON issuer.payouts (env_id, claim_id);

CREATE TABLE IF NOT EXISTS issuer.funding (
    env_id          UUID NOT NULL,
    funding_id      UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    reference       BIGINT NOT NULL,
    posting_id      UUID,
    status          TEXT NOT NULL DEFAULT 'unverified'
                    CHECK (status IN ('unverified', 'verified', 'rejected')),
    evidence        JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, funding_id)
);

CREATE TABLE IF NOT EXISTS issuer.mint_receipts (
    env_id          UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    posting_ref     BIGINT NOT NULL,
    block_height    BIGINT NOT NULL,
    request_id      UUID NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, asset_id, posting_ref)
);

CREATE TABLE IF NOT EXISTS issuer.daily_limits (
    env_id          UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    day             DATE NOT NULL,
    limit_minor     BIGINT NOT NULL CHECK (limit_minor >= 0),
    reason          TEXT NOT NULL,
    disclosure_ref  UUID,
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, asset_id, day)
);

ALTER TABLE issuer.requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer.requests FORCE ROW LEVEL SECURITY;
CREATE POLICY issuer_requests_tenant ON issuer.requests
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE issuer.claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer.claims FORCE ROW LEVEL SECURITY;
CREATE POLICY issuer_claims_tenant ON issuer.claims
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE issuer.payouts ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer.payouts FORCE ROW LEVEL SECURITY;
CREATE POLICY issuer_payouts_tenant ON issuer.payouts
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE issuer.funding ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer.funding FORCE ROW LEVEL SECURITY;
CREATE POLICY issuer_funding_tenant ON issuer.funding
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE issuer.mint_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer.mint_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY issuer_mint_receipts_tenant ON issuer.mint_receipts
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE issuer.daily_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer.daily_limits FORCE ROW LEVEL SECURITY;
CREATE POLICY issuer_daily_limits_tenant ON issuer.daily_limits
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE TABLE IF NOT EXISTS issuer.outbox (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    event_type          TEXT NOT NULL,
    stream_family       TEXT NOT NULL,
    payload             JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed             BOOLEAN NOT NULL DEFAULT false,
    relayed_at          TIMESTAMPTZ,
    relay_attempts      INTEGER NOT NULL DEFAULT 0,
    next_retry_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_issuer_outbox_unrelayed
    ON issuer.outbox (created_at) WHERE relayed = false;
ALTER TABLE issuer.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer.outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY issuer_outbox_select ON issuer.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE POLICY issuer_outbox_insert ON issuer.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE POLICY issuer_outbox_update ON issuer.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION issuer.issuer_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('issuer_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS issuer_outbox_notify ON issuer.outbox;
CREATE TRIGGER issuer_outbox_notify AFTER INSERT ON issuer.outbox
    FOR EACH ROW EXECUTE FUNCTION issuer.issuer_notify_outbox();

CREATE TABLE IF NOT EXISTS issuer.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_issuer_audit_journal_unpushed
    ON issuer.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE issuer.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE issuer.audit_journal FORCE ROW LEVEL SECURITY;
CREATE POLICY issuer_audit_journal_dml ON issuer.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chain8_issuer_service') THEN
        ALTER ROLE chain8_issuer_service SET search_path = issuer, public;
        GRANT USAGE ON SCHEMA issuer TO chain8_issuer_service;
        GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA issuer TO chain8_issuer_service;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA issuer TO chain8_issuer_service;
    END IF;
END $$;
