-- Allow Bazel downloads to be recorded in bandwidth_daily alongside nix, go, and sccache.
ALTER TABLE public.bandwidth_daily
    DROP CONSTRAINT IF EXISTS bandwidth_daily_product_valid;

ALTER TABLE public.bandwidth_daily
    ADD CONSTRAINT bandwidth_daily_product_valid
    CHECK ((product = ANY (ARRAY['nix'::text, 'go'::text, 'sccache'::text, 'bazel'::text])));
