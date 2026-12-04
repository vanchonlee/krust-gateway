//! Generates Rust types from api/gw/v1alpha1 with protox, so building the
//! proxy needs no protoc.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?).join("../../../api");
    let proto = api.join("gw/v1alpha1/resources.proto");
    println!("cargo:rerun-if-changed={}", proto.display());

    let descriptors = protox::compile([&proto], [&api])?;
    prost_build::Config::new()
        .enable_type_names()
        .type_name_domain(["."], "type.googleapis.com")
        .compile_fds(descriptors)?;
    Ok(())
}
