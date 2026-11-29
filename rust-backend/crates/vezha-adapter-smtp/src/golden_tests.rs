use crate::message::build_message;
use vezha_application::Mail;

fn show(from: &str, to: &str, subject: &str, body: &str) {
    let mail = Mail {
        to: to.to_string(),
        subject: subject.to_string(),
        body: body.to_string(),
    };
    match build_message(from, &mail) {
        Ok(m) => {
            let raw = String::from_utf8_lossy(&m.formatted()).into_owned();
            let head: String = raw.chars().take(700).collect();
            let longest = raw.split("\r\n").map(|l| l.len()).max().unwrap_or(0);
            println!(
                "OK subj_len={} longest_line={longest}\n{:?}",
                subject.len(),
                head
            );
        }
        Err(e) => println!("ERR {:?} {:?} {:?} -> {e:?}", from, to.len(), subject.len()),
    }
}

#[test]
fn explore() {
    let f = "Vezha <noreply@example.test>";
    show(f, "a@example.test", &"s".repeat(2000), "b");
    show(f, "a@example.test", &"é".repeat(300), "b");
    show(f, "a@example.test", "x", "a\rb");
    show(f, "a@example.test", "x", "a\0b");
    show(f, "a@example.test", "x", &"l".repeat(1500));
    show(f, "a@example.test", "x", "a\u{1b}[31mb\tc");
    show(f, "\"a\\\r\nBcc: e@example.test\"@example.test", "x", "b");
    show(f, "\"a b\"@example.test", "x", "b");
    show(f, &format!("{} <a@example.test>", "N".repeat(2000)), "x", "b");
    show("a@example.test", "a@example.test", "x", "b");
    show("", "a@example.test", "x", "b");
    show(f, "a@example.test", "Your code is \r\n123", "b");
    show(f, "A. B. <a@example.test>", "x", "b");
    show(f, "(c) a@example.test", "x", "b");
    show(f, "<a@example.test>", "x", "b");
    show(f, "a@[127.0.0.1]", "x", "b");
    show(f, "a@localhost", "x", "b");
}
