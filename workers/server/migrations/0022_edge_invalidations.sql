-- Public Nix reads on organization hosts may be cached at the CDN edge. Every
-- change that alters such a response enqueues its invalidation here, in the
-- same transaction as the change, so no write path can forget to purge.
-- `cdn::drain_edge` turns rows into provider purges and deletes them.
--
-- A row names an organization host (its slug), optionally one cache on it,
-- and optionally one narinfo in that cache:
--   host only               every cached response on the host (slug change)
--   host + cache            every cached response for the cache
--   host + cache + hash     that cache's `<hash>.narinfo`
-- Only public caches are ever edge-cached, so private changes enqueue nothing.

CREATE TABLE public.edge_invalidations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    host text NOT NULL,
    cache_name text,
    store_path_hash text,
    not_before timestamptz NOT NULL DEFAULT now(),
    CHECK (store_path_hash IS NULL OR cache_name IS NOT NULL)
);

CREATE INDEX edge_invalidations_due ON public.edge_invalidations (not_before, id);

-- Publication turns cached misses into hits. A read that missed just before
-- the commit can still reach the edge after the first purge, so a second purge
-- follows once any such in-flight response has finished.
CREATE FUNCTION public.edge_invalidate_published() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    INSERT INTO public.edge_invalidations (host, cache_name, store_path_hash, not_before)
    SELECT o.slug, c.name, p.store_path_hash, d.at
    FROM added p
    JOIN public.caches c ON c.id = p.cache_id AND c.is_public
    JOIN public.orgs o ON o.id = c.org_id
    CROSS JOIN (VALUES (now()), (now() + interval '10 seconds')) d(at);
    IF FOUND THEN
        PERFORM pg_notify('edge_invalidations', '');
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER edge_invalidate_published AFTER INSERT ON public.published_paths
    REFERENCING NEW TABLE AS added FOR EACH STATEMENT
    EXECUTE FUNCTION public.edge_invalidate_published();

-- Withdrawal, eviction, retention, and clearing a cache. Deletions cascading
-- from a deleted cache find no cache row here; the cache trigger covers them.
CREATE FUNCTION public.edge_invalidate_withdrawn() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    INSERT INTO public.edge_invalidations (host, cache_name, store_path_hash)
    SELECT o.slug, c.name, p.store_path_hash
    FROM removed p
    JOIN public.caches c ON c.id = p.cache_id AND c.is_public
    JOIN public.orgs o ON o.id = c.org_id;
    IF FOUND THEN
        PERFORM pg_notify('edge_invalidations', '');
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER edge_invalidate_withdrawn AFTER DELETE ON public.published_paths
    REFERENCING OLD TABLE AS removed FOR EACH STATEMENT
    EXECUTE FUNCTION public.edge_invalidate_withdrawn();

-- Visibility, name, owner, and signing changes alter every response of a
-- public cache. Becoming public needs nothing: private responses are never
-- edge-cached, and an unknown or private cache's misses are not either.
CREATE FUNCTION public.edge_invalidate_cache() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.is_public AND (TG_OP = 'DELETE'
        OR NEW.is_public IS DISTINCT FROM OLD.is_public
        OR NEW.name IS DISTINCT FROM OLD.name
        OR NEW.org_id IS DISTINCT FROM OLD.org_id
        OR NEW.signing_key_name IS DISTINCT FROM OLD.signing_key_name
        OR NEW.signing_public_key IS DISTINCT FROM OLD.signing_public_key
        OR NEW.signing_key_sealed IS DISTINCT FROM OLD.signing_key_sealed)
    THEN
        INSERT INTO public.edge_invalidations (host, cache_name)
        SELECT o.slug, OLD.name FROM public.orgs o WHERE o.id = OLD.org_id;
    END IF;
    IF FOUND THEN
        PERFORM pg_notify('edge_invalidations', '');
    END IF;
    RETURN NULL;
END $$;

-- Listing the columns keeps frequent totals updates from firing it at all.
CREATE TRIGGER edge_invalidate_cache
    AFTER DELETE OR UPDATE OF is_public, name, org_id, signing_key_name,
        signing_public_key, signing_key_sealed
    ON public.caches
    FOR EACH ROW EXECUTE FUNCTION public.edge_invalidate_cache();

-- Turning Nix off makes a public cache's Nix reads unknown.
CREATE FUNCTION public.edge_invalidate_protocol() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.protocol = 'nix' THEN
        INSERT INTO public.edge_invalidations (host, cache_name)
        SELECT o.slug, c.name
        FROM public.caches c JOIN public.orgs o ON o.id = c.org_id
        WHERE c.id = OLD.cache_id AND c.is_public;
    END IF;
    IF FOUND THEN
        PERFORM pg_notify('edge_invalidations', '');
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER edge_invalidate_protocol AFTER DELETE ON public.cache_protocols
    FOR EACH ROW EXECUTE FUNCTION public.edge_invalidate_protocol();

-- A slug change moves every cache to a new host; the old host keeps answering
-- during the move, but no longer with the edge-cached responses. Deleting an
-- organization cascades to caches after its row is gone, so purge the host.
CREATE FUNCTION public.edge_invalidate_org() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' OR NEW.slug IS DISTINCT FROM OLD.slug THEN
        INSERT INTO public.edge_invalidations (host) VALUES (OLD.slug);
    END IF;
    IF FOUND THEN
        PERFORM pg_notify('edge_invalidations', '');
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER edge_invalidate_org AFTER DELETE OR UPDATE OF slug ON public.orgs
    FOR EACH ROW EXECUTE FUNCTION public.edge_invalidate_org();
