fn main() {
    pkg_config::Config::new()
        .atleast_version("1.5")
        .probe("libzstd")
        .expect("libzstd (use nix develop)");
}
