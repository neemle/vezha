
// ===== QA R3 (backend): shapes with no SQL-shaped literal that name no driver type in a way the scan counts =====
mod qa_r3 {
    // b1: generic over the trait, the statement is a parameter
    pub async fn generic_helper<C: tokio_postgres::GenericClient>(c: &C, s: &str) {
        let _ = c.batch_execute(s).await;
    }
    // b5: the wire protocol by hand over a plain TcpStream (a simple-query message), no driver at all
    pub fn raw_wire(mut s: std::net::TcpStream, text: &[u8]) {
        use std::io::Write;
        let mut msg = vec![b'Q'];
        msg.extend_from_slice(&((text.len() as u32 + 5).to_be_bytes()));
        msg.extend_from_slice(text);
        msg.push(0);
        let _ = s.write_all(&msg);
    }
}
