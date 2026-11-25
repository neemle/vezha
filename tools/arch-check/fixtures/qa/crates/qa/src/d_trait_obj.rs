// EXPECT: forbidden-crate-use=2
pub fn f(_x: &dyn tonic::service::Interceptor) -> Box<dyn axum::response::IntoResponse> { todo!() }
