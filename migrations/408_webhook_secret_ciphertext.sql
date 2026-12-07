-- 408_webhook_secret_ciphertext.sql
-- Webhook signing secrets are stored as AES-256-GCM ciphertext, never as
-- plaintext (backlog ec302794).
--
-- ===================================================================
-- 1. WHY
--
-- 085 created `webhook_subscriptions.secret TEXT NOT NULL` and said so in its
-- column comment: "Stored in plaintext ... Encrypting it at rest is a separate,
-- unowned obligation." Anyone who can read the table (a backup, a replica, a
-- maintenance login, a leaked dump) can forge `X-EpiGraph-Signature` for every
-- subscriber. After this migration the table holds only:
--
--   * `secret_ciphertext`: the AES-256-GCM output (ciphertext with the 16-byte
--     tag appended), as `epigraph_crypto::encryption::encrypt` returns it;
--   * `secret_nonce`: its 12-byte nonce;
--   * `secret_key_id`: the operator's name for the key that sealed it
--     (`EPIGRAPH_WEBHOOK_SECRET_KEY_ID`).
--
-- The key is not in the database. The API reads it from
-- `EPIGRAPH_WEBHOOK_SECRET_KEY` (32 bytes, base64); see `docs/deploy.md`.
-- The additional authenticated data binds the subscription id and the key id,
-- so a ciphertext copied onto another row, or relabelled with another key id,
-- does not open.
--
-- ===================================================================
-- 2. THE GUARD
--
-- An existing row holds a plaintext secret that this migration cannot
-- encrypt: SQL has no access to the key. Dropping the column would destroy
-- the secret (the subscriber could no longer verify anything we send), and
-- filling the new columns with anything else would be a row that never
-- opens. So the migration refuses while the table has any row. The operator
-- re-encrypts (or re-registers) those subscriptions first; until then this
-- migration does not apply, and nothing else changes.
--
-- ===================================================================
-- 3. THE SHAPE
--
-- `DROP COLUMN secret` also drops 085's `webhook_subscriptions_secret_min_len`
-- CHECK (a column's own constraints go with it). The floor it stated is
-- restated on the ciphertext: `MIN_SECRET_LENGTH` (32 bytes) plus the 16-byte
-- tag is 48. The nonce is exactly 12 bytes, and the key id is not blank.
--
-- NOT NULL without a default is safe only because the table is empty (the
-- guard above). Table-level grants, the `role_agent_write_check` statement
-- trigger (166) and the table's row-security setting are properties of the
-- table, not of a column, so they carry over unchanged. No function reads
-- `secret`.
--
-- Transactional (no `-- no-transaction` header): the guard and the ALTER
-- commit together or not at all.

SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.webhook_subscriptions) THEN
        RAISE EXCEPTION 'webhook_subscriptions has rows: re-encrypt them before dropping plaintext (ec302794)'
            USING ERRCODE = '55000';
    END IF;
END $$;

ALTER TABLE public.webhook_subscriptions
    DROP COLUMN secret,
    ADD COLUMN secret_ciphertext bytea NOT NULL,
    ADD COLUMN secret_nonce      bytea NOT NULL,
    ADD COLUMN secret_key_id     text  NOT NULL,
    ADD CONSTRAINT webhook_subscriptions_secret_ciphertext_min_len
        CHECK (octet_length(secret_ciphertext) >= 48),
    ADD CONSTRAINT webhook_subscriptions_secret_nonce_len
        CHECK (octet_length(secret_nonce) = 12),
    ADD CONSTRAINT webhook_subscriptions_secret_key_id_not_blank
        CHECK (btrim(secret_key_id) <> '');

COMMENT ON COLUMN public.webhook_subscriptions.secret_ciphertext IS
  'HMAC-SHA256 signing secret, sealed with AES-256-GCM under the API''s '
  'EPIGRAPH_WEBHOOK_SECRET_KEY (ciphertext with the 16-byte tag appended). '
  'The AAD binds the subscription id and secret_key_id. The plaintext is '
  'opened only at delivery, never stored and never serialised into an API '
  'response (migration 408).';

COMMENT ON COLUMN public.webhook_subscriptions.secret_nonce IS
  'The 12-byte AES-GCM nonce secret_ciphertext was sealed with (migration 408).';

COMMENT ON COLUMN public.webhook_subscriptions.secret_key_id IS
  'EPIGRAPH_WEBHOOK_SECRET_KEY_ID of the key that sealed secret_ciphertext. '
  'Delivery refuses (delivers nothing) when it differs from the configured '
  'key id (migration 408).';
