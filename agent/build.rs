fn main() -> Result<(), Box<dyn std::error::Error>> {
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
