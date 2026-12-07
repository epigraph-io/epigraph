-- ===================================================================
-- 408-undo.sql: take migration 408 (webhook signing secrets as AES-GCM
-- ciphertext) back out, in ONE transaction, on the migration (superuser)
-- DSN.
--
-- VALID ONLY WHILE `webhook_subscriptions` IS EMPTY. It refuses otherwise.
-- A 408 row holds only ciphertext; SQL has no access to the key, so this
-- script cannot turn it back into the plaintext `secret` a pre-408 binary
-- reads, and re-adding `secret text NOT NULL` over existing rows has no
-- value to fill in. To roll back with subscriptions present, delete them
-- (their owners re-register on the old binary) or decrypt them out of band
-- with the key first. That is an operator decision, not part of this undo.
--
-- READ FIRST: roll the binaries back to a build before 408 FIRST. A 408
-- binary writes and reads the three ciphertext columns; once they are dropped
-- its webhook registration and boot hydration fail.
--
-- WHAT IT DOES:
--   1. Refuses while the table has any row.
--   2. Drops 408's three columns (their CHECK constraints go with them).
--   3. Re-adds 085's `secret text NOT NULL`, its
--      `webhook_subscriptions_secret_min_len` CHECK and its column comment.
--
-- WHAT IT LEAVES:
--   * 408's `_sqlx_migrations` row; delete it as well if 408 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 408;
--   * `secret` comes back as the LAST column (085 had it in the middle).
--     Every reader names its columns, so the position changes nothing.
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.webhook_subscriptions) THEN
        RAISE EXCEPTION 'webhook_subscriptions has rows: 408-undo is valid only on an empty table '
                        '(their secrets exist only as ciphertext); nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $$;

ALTER TABLE public.webhook_subscriptions
    DROP COLUMN IF EXISTS secret_ciphertext,
    DROP COLUMN IF EXISTS secret_nonce,
    DROP COLUMN IF EXISTS secret_key_id;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public' AND table_name = 'webhook_subscriptions'
                      AND column_name = 'secret') THEN
        ALTER TABLE public.webhook_subscriptions
            ADD COLUMN secret text NOT NULL,
            ADD CONSTRAINT webhook_subscriptions_secret_min_len
                CHECK (octet_length(secret) >= 32);
    END IF;
END $$;

COMMENT ON COLUMN public.webhook_subscriptions.secret IS
  'HMAC-SHA256 signing secret. Stored in plaintext, exactly as the in-memory '
  'store held it — this migration moves the secret from process memory to disk '
  'and does not pretend to improve its handling. It is never serialised into '
  'an API response (#[serde(skip_serializing)] on WebhookSubscription.secret). '
  'Encrypting it at rest is a separate, unowned obligation.';

COMMIT;
