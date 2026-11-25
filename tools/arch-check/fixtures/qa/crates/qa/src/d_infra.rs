// EXPECT: infra-literal-nats=2 infra-literal-redis=1 infra-literal-url=2
pub const SUBJECT: &str = "vezha.telemetry.in";
pub fn f(id: u64) -> (String, &'static str, &'static str, &'static str) {
    (format!("vezha.cmd.{id}"), "vezha:nonce", "https://example.test/a", "http://localhost:3000")
}
pub const PROTO: &str = "vezha.v1.Agent";
