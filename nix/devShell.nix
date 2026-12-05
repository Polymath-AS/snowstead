{ pkgs, rustToolchain }:

pkgs.mkShell {
  ZSTD_SYS_USE_PKG_CONFIG = "1";
  RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
  packages = [
    pkgs.nodejs_22
    pkgs.pnpm
    # Wrangler comes from the pnpm workspace (`pnpm exec wrangler`); the
    # nixpkgs build is a 1.9 GB closure that cache.nixos.org often misses.
    rustToolchain
    pkgs.pkg-config
    pkgs.zstd
    # The GOCACHEPROG helper and real compiler-client checks.
    pkgs.go
    pkgs.sccache
    pkgs.bazel_8
    pkgs.stdenv.cc
    # Tests run against a throwaway cluster (scripts/with-postgres.sh).
    pkgs.postgresql
    # Disposable S3 endpoint for the R2-backed server's real-client tests.
    pkgs.minio
    pkgs.minio-client
    pkgs.jq
  ];
}
