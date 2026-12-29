-- Undo migration 565 (matcher_words_on_links_of_sealed_claims, wave F1): there is
-- nothing to undo, and this changes nothing.
--
-- 565 created no function, trigger, policy or grant. It took the matcher's words
-- about sealed claims, and the attestations made over them, off links. Nothing
-- keeps a copy of either, so they cannot be restored.
--
-- ORDER: none. No binary needs rolling back. 565's `_sqlx_migrations` row stays.
BEGIN;
DO $$ BEGIN
    RAISE NOTICE '565-undo: nothing was changed; the words that 565 took off links are not '
                 'kept anywhere and cannot be restored';
END $$;
COMMIT;
