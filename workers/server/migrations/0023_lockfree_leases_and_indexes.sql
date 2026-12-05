-- Lock-free lease tables/columns, missing go_entries indexes, lock-free
-- eviction triggers, and removal of unused sccache_usage hot-row triggers.

-- Mirror sccache_entries_quota_expiry and sccache_entries_staging for go_entries.
CREATE INDEX go_entries_quota_expiry
    ON public.go_entries USING btree (cache_id, generation, expires_at);

CREATE INDEX go_entries_staging
    ON public.go_entries USING btree (cache_id, expires_at)
    WHERE (uploaded_at IS NULL);

-- Remove FOR UPDATE from cache deletion and reset eviction-logging triggers.
CREATE OR REPLACE FUNCTION public.log_cache_deletion() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    INSERT INTO eviction_logs (org_id, cache_id, cache, product, key, size, last_accessed_at, reason)
    SELECT OLD.org_id, OLD.id, OLD.name, 'go', action, size, last_accessed_at, 'clear'
    FROM go_entries
    WHERE cache_id = OLD.id
        AND generation = OLD.go_generation
        AND uploaded_at IS NOT NULL;
    INSERT INTO eviction_logs (org_id, cache_id, cache, product, key, size, last_accessed_at, reason)
    SELECT OLD.org_id, OLD.id, OLD.name, 'sccache', action, size, last_accessed_at, 'clear'
    FROM sccache_entries
    WHERE cache_id = OLD.id
        AND generation = OLD.sccache_generation
        AND uploaded_at IS NOT NULL;
    RETURN OLD;
END $$;

CREATE OR REPLACE FUNCTION public.log_cache_reset() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.go_generation IS DISTINCT FROM OLD.go_generation THEN
        INSERT INTO eviction_logs (org_id, cache_id, cache, product, key, size, last_accessed_at, reason)
        SELECT OLD.org_id, OLD.id, OLD.name, 'go', action, size, last_accessed_at,
            coalesce(nullif(current_setting('snowstead.eviction_reason', true), ''), 'clear')
        FROM go_entries
        WHERE cache_id = OLD.id
            AND generation = OLD.go_generation
            AND uploaded_at IS NOT NULL;
    END IF;
    IF NEW.sccache_generation IS DISTINCT FROM OLD.sccache_generation THEN
        INSERT INTO eviction_logs (org_id, cache_id, cache, product, key, size, last_accessed_at, reason)
        SELECT OLD.org_id, OLD.id, OLD.name, 'sccache', action, size, last_accessed_at,
            coalesce(nullif(current_setting('snowstead.eviction_reason', true), ''), 'clear')
        FROM sccache_entries
        WHERE cache_id = OLD.id
            AND generation = OLD.sccache_generation
            AND uploaded_at IS NOT NULL;
    END IF;
    RETURN NEW;
END $$;

-- Drop unused sccache_usage triggers that serialized concurrent sccache writes
-- onto a single per-minute summary row via implicit Postgres tuple locks.
DROP TRIGGER IF EXISTS sccache_usage_insert ON public.sccache_entries;
DROP TRIGGER IF EXISTS sccache_usage_update ON public.sccache_entries;
DROP TRIGGER IF EXISTS sccache_usage_delete ON public.sccache_entries;

-- Lock-free CAS lease table replacing the `evict:<org>` advisory lock.
CREATE TABLE public.org_eviction_leases (
    org_id text PRIMARY KEY,
    claim_id text NOT NULL,
    lease_expires_at timestamptz NOT NULL
);

-- Lock-free CAS lease columns replacing FOR UPDATE SKIP LOCKED on edge_invalidations.
ALTER TABLE public.edge_invalidations
    ADD COLUMN claim_id text,
    ADD COLUMN lease_expires_at timestamptz;

-- Global slug uniqueness across both `orgs.slug` and `orgs.moving_from`,
-- replacing the `org-slugs` advisory lock.
CREATE TABLE public.org_slug_claims (
    slug text PRIMARY KEY,
    org_id text NOT NULL REFERENCES public.orgs(id) ON DELETE CASCADE
);

INSERT INTO public.org_slug_claims (slug, org_id)
SELECT slug, id FROM public.orgs
UNION ALL
SELECT moving_from, id FROM public.orgs WHERE moving_from IS NOT NULL
ON CONFLICT DO NOTHING;

CREATE FUNCTION public.sync_org_slug_claims() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO public.org_slug_claims (slug, org_id) VALUES (NEW.slug, NEW.id);
        IF NEW.moving_from IS NOT NULL AND NEW.moving_from <> NEW.slug THEN
            INSERT INTO public.org_slug_claims (slug, org_id) VALUES (NEW.moving_from, NEW.id);
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF OLD.slug IS DISTINCT FROM NEW.slug AND OLD.slug IS DISTINCT FROM NEW.moving_from THEN
            DELETE FROM public.org_slug_claims WHERE slug = OLD.slug AND org_id = OLD.id;
        END IF;
        IF OLD.moving_from IS NOT NULL
            AND OLD.moving_from IS DISTINCT FROM NEW.slug
            AND OLD.moving_from IS DISTINCT FROM NEW.moving_from THEN
            DELETE FROM public.org_slug_claims WHERE slug = OLD.moving_from AND org_id = OLD.id;
        END IF;
        IF NEW.slug IS DISTINCT FROM OLD.slug AND NEW.slug IS DISTINCT FROM OLD.moving_from THEN
            INSERT INTO public.org_slug_claims (slug, org_id) VALUES (NEW.slug, NEW.id);
        END IF;
        IF NEW.moving_from IS NOT NULL
            AND NEW.moving_from IS DISTINCT FROM NEW.slug
            AND NEW.moving_from IS DISTINCT FROM OLD.slug
            AND NEW.moving_from IS DISTINCT FROM OLD.moving_from THEN
            INSERT INTO public.org_slug_claims (slug, org_id) VALUES (NEW.moving_from, NEW.id);
        END IF;
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER sync_org_slug_claims
    AFTER INSERT OR UPDATE OF slug, moving_from ON public.orgs
    FOR EACH ROW EXECUTE FUNCTION public.sync_org_slug_claims();
