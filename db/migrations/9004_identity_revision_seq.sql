-- Provider revisions come from one sequence, so a revision is never used twice:
-- a draft that is discarded and made again, or made after an activation, starts
-- above every revision an admin may still hold. Fork series (see 9001).
-- Safe to run again: the sequence only ever moves up.
CREATE SEQUENCE IF NOT EXISTS identity_provider_revision_seq;

DO $$
DECLARE
    top    bigint;
    issued bigint;
BEGIN
    SELECT COALESCE(max(revision), 0) INTO top FROM identity_providers;
    SELECT CASE WHEN is_called THEN last_value ELSE 0 END INTO issued FROM identity_provider_revision_seq;
    IF top > issued THEN
        PERFORM setval('identity_provider_revision_seq', top);
    END IF;
END
$$;
