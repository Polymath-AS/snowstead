{
  lib,
  craneLib,
  pkg-config,
  zstd,
  cacert,
  src,
  features ? [ ],
}:

craneLib.buildPackage (
  {
    pname =
      "snowstead-server" + lib.optionalString (features != [ ]) "-${lib.concatStringsSep "-" features}";
    version = "0.1.0";
    src = lib.cleanSourceWith {
      inherit src;
      filter =
        path: type:
        let
          rel = lib.removePrefix "${toString src}/" (toString path);
          top = builtins.head (lib.splitString "/" rel);
        in
        lib.cleanSourceFilter path type
        && !(builtins.elem (baseNameOf path) [
          "node_modules"
          "target"
        ])
        && (
          builtins.elem top [
            "Cargo.toml"
            "Cargo.lock"
            "LICENSE"
          ]
          || rel == "apps"
          || rel == "apps/cli"
          || lib.hasPrefix "apps/cli/" rel
          || rel == "workers"
          || rel == "workers/server"
          || lib.hasPrefix "workers/server/" rel
          || rel == "pkg"
          || rel == "pkg/nix-archive"
          || lib.hasPrefix "pkg/nix-archive/" rel
          || rel == "pkg/cache-types"
          || lib.hasPrefix "pkg/cache-types/" rel
          || rel == "pkg/protocol"
          || lib.hasPrefix "pkg/protocol/" rel
        );
    };

    # Features apply to both the dependency cache and the final build.
    cargoExtraArgs =
      "--locked --package snowstead-server"
      + lib.optionalString (features != [ ]) " --features ${lib.concatStringsSep "," features}";
    # Database contract tests run separately with scripts/with-postgres.sh.
    cargoTestExtraArgs = "--lib";
    nativeBuildInputs = [
      pkg-config
    ];
    buildInputs = [ zstd ];
    SQLX_OFFLINE = "true";
    SSL_CERT_FILE = "${cacert}/etc/ssl/certs/ca-bundle.crt";
    ZSTD_SYS_USE_PKG_CONFIG = "1";
    meta.mainProgram = "snowstead-server";
  }
  // lib.optionalAttrs (builtins.elem "profiling" features) {
    RUST_MIN_STACK = "16777216";
  }
)
