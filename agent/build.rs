fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The build needs no system protoc: protoc-bin-vendored ships one (the backend's build.rs does the
    // same). A PROTOC set by the caller still wins (a distribution that builds against its own protoc); an EMPTY
    // PROTOC (`PROTOC=` in a shell or an unset-by-assignment in a CI file) names no protoc and counts as unset.
    if std::env::var_os("PROTOC").is_none_or(|v| v.is_empty()) {
        let protoc = protoc_bin_vendored::protoc_bin_path()?;
        std::env::set_var("PROTOC", protoc);
    }
    tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(
            &[
                "../proto/vezha/v1/common.proto",
                "../proto/vezha/v1/events.proto",
                "../proto/vezha/v1/agent_control.proto",
                "../proto/vezha/v1/enrollment.proto",
            ],
            &["../proto"],
        )?;
    Ok(())
}
