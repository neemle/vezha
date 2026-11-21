pub mod client;
pub mod stream;

pub mod proto {
    tonic::include_proto!("vezha.v1");
}
