use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    unsafe {
        std::env::set_var("PROTOC", protoc);
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("../../../proto");
    let proto_files = [
        "vezha/v1/common.proto",
        "vezha/v1/events.proto",
        "vezha/v1/agent_control.proto",
        "vezha/v1/enrollment.proto",
    ];

    let files: Vec<PathBuf> = proto_files
        .iter()
        .map(|relative| proto_root.join(relative))
        .collect();

    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
    }
    println!("cargo:rerun-if-changed={}", proto_root.display());

    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&files, std::slice::from_ref(&proto_root))?;

    Ok(())
}
