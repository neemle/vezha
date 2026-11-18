pub mod client;
pub mod stream;

// generated tonic client: `Result<_, tonic::Status>` is flagged by clippy 1.100, the code is not ours
#[allow(clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("vezha.v1");
}
