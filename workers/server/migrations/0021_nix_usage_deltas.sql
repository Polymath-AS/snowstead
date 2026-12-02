-- Decouple Nix path publication from synchronous updates on the single `caches`
-- row so concurrent publications into the same cache never serialize on it.
-- `published_paths_totals` appends lightweight delta rows here; exact totals
-- combine `caches(path_count, size)` with uncompacted deltas, and a background
-- compactor folds committed deltas back into `caches` in sorted cache ID order.

CREATE TABLE public.nix_cache_usage_deltas (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cache_id integer NOT NULL REFERENCES public.caches(id) ON DELETE CASCADE,
    path_delta bigint NOT NULL,
    size_delta bigint NOT NULL
);

CREATE INDEX nix_cache_usage_deltas_cache_id_idx
    ON public.nix_cache_usage_deltas (cache_id);

CREATE OR REPLACE FUNCTION public.published_paths_totals() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO public.nix_cache_usage_deltas (cache_id, path_delta, size_delta)
        SELECT p.cache_id, count(*), sum(b.file_size)
        FROM added p
        JOIN public.blob_objects b ON b.id = p.blob_object_id
        GROUP BY p.cache_id;
    ELSE
        -- The caches join skips cascaded deletions after cache removal;
        -- ON DELETE CASCADE removes that cache's delta rows automatically.
        INSERT INTO public.nix_cache_usage_deltas (cache_id, path_delta, size_delta)
        SELECT p.cache_id, -count(*), -sum(b.file_size)
        FROM removed p
        JOIN public.blob_objects b ON b.id = p.blob_object_id
        JOIN public.caches c ON c.id = p.cache_id
        GROUP BY p.cache_id;
    END IF;
    RETURN NULL;
END $$;

CREATE OR REPLACE VIEW public.bazel_retention AS
WITH usage AS (
    SELECT org_id, SUM(size)::bigint AS size FROM (
        SELECT org_id, size FROM public.caches
        UNION ALL
        SELECT c.org_id, d.size_delta AS size
        FROM public.nix_cache_usage_deltas d
        JOIN public.caches c ON c.id = d.cache_id
        UNION ALL
        SELECT c.org_id, e.size FROM public.go_entries e JOIN public.caches c ON c.id = e.cache_id
            WHERE e.generation = c.go_generation AND e.uploaded_at IS NOT NULL AND e.expires_at > NOW()
        UNION ALL
        SELECT c.org_id, e.size FROM public.sccache_entries e JOIN public.caches c ON c.id = e.cache_id
            WHERE e.generation = c.sccache_generation AND e.uploaded_at IS NOT NULL AND e.expires_at > NOW()
    ) entries GROUP BY org_id
)
SELECT b.cache_id, b.generation, b.capacity,
    LEAST(b.capacity, CASE WHEN o.storage_limit IS NULL THEN b.capacity
        ELSE GREATEST(0, o.storage_limit - COALESCE(u.size, 0)) /
            COUNT(*) OVER (PARTITION BY o.id) END)::bigint AS target
FROM public.bazel_caches b JOIN public.caches c ON c.id = b.cache_id
JOIN public.orgs o ON o.id = c.org_id LEFT JOIN usage u ON u.org_id = o.id;
