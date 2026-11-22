//! A live run of the real `MODE=enrollment` binary against a throwaway Postgres (VEZHA-230 QA).
//!
//! It needs `VEZHA_QA_BINARY` (the built `vezha-backend` of the build to look at) and
//! `VEZHA_QA_MODE` (`old` = the tip before the ticket, `new` = this ticket); without
//! `VEZHA_QA_BINARY` it does nothing, so the DB tier (which runs every `#[ignore]`d test) passes
//! it by. It prints a timeline (run it with `--nocapture`). A short cooldown (8 s) and a
//! per-peer limit of 3 are set through the environment of the binary, which sits "behind one
//! proxy" (`TRUSTED_PROXY_COUNT=1`; the client writes `X-Forwarded-For` as Traefik would).

use super::*;
use std::process::Stdio;

const ATTACKER_A: &str = "203.0.113.66";
const ATTACKER_B: &str = "203.0.113.67";
const ATTACKER_C: &str = "203.0.113.70";
const LEGIT: &str = "198.51.100.7";

fn say(started: Instant, text: &str) {
    eprintln!("[{:6.1}s] {text}", started.elapsed().as_secs_f64());
}

async fn wait_listening(addr: std::net::SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("the enrollment binary did not listen on {addr} within 60 s");
}

#[tokio::test]
#[ignore = "a live run: needs VEZHA_QA_BINARY, VEZHA_QA_MODE and VEZHA_TEST_DATABASE_URL"]
async fn qa_live_run_of_the_real_enrollment_binary() {
    // In the DB tier (every ignored test runs there) there is no binary to look at: a no-op.
    let Ok(binary) = std::env::var("VEZHA_QA_BINARY") else {
        eprintln!("qa_live_run: VEZHA_QA_BINARY is not set, nothing to run");
        return;
    };
    let new = match std::env::var("VEZHA_QA_MODE").as_deref() {
        Ok("new") => true,
        Ok("old") => false,
        other => panic!("VEZHA_QA_MODE must be old or new, got {other:?}"),
    };
    let codes = Codes::create().await;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let log = std::fs::File::create(format!(
        "/tmp/qa-enrollment-{}.log",
        if new { "new" } else { "old" }
    ))
    .expect("a log file");
    /// Kills the binary when the test ends, however it ends.
    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut command = std::process::Command::new(&binary);
    command
        .env_clear()
        .env("MODE", "enrollment")
        .env("PORT", port.to_string())
        .env("BUSINESS_DB_CONNECTION", &codes.url)
        .env("RUST_LOG", "info")
        .env("ENROLMENT_LOCK_COOLDOWN_SECONDS", "8")
        .env("ENROLMENT_PEER_FAILURE_LIMIT", "3")
        .env("ENROLMENT_PEER_FAILURE_WINDOW_SECONDS", "600")
        .env("TRUSTED_PROXY_COUNT", "1")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log));
    let _child = Kill(command.spawn().expect("start the enrollment binary"));
    let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    wait_listening(addr).await;
    let client = EnrollmentClient::connect_to(addr).await;
    let started = Instant::now();
    say(
        started,
        &format!(
            "enrollment binary ({}) listening on {addr}",
            if new {
                "NEW: VEZHA-230"
            } else {
                "OLD: before VEZHA-230"
            }
        ),
    );

    // --- the attack of the ticket: an attacker who knows the cluster id locks the join code ---
    let cluster = 0;
    let right = codes.stored_code(EnrolmentOtp::Join, cluster);
    for n in 0..3 {
        let refused = guess(
            &client,
            &codes,
            EnrolmentOtp::Join,
            cluster,
            &format!("11111{n}"),
            Some(ATTACKER_A),
        )
        .await
        .expect_err("wrong");
        say(
            started,
            &format!("attacker A guess {} -> {}", n + 1, status_text(&refused)),
        );
    }
    for n in 3..5 {
        let refused = guess(
            &client,
            &codes,
            EnrolmentOtp::Join,
            cluster,
            &format!("11111{n}"),
            Some(ATTACKER_B),
        )
        .await
        .expect_err("wrong");
        say(
            started,
            &format!("attacker B guess {} -> {}", n + 1, status_text(&refused)),
        );
    }
    say(
        started,
        &format!(
            "row after 5 wrong guesses (attempts, no-timestamp) = {:?}",
            codes.row(EnrolmentOtp::Join, cluster).await
        ),
    );
    let refused = guess(
        &client,
        &codes,
        EnrolmentOtp::Join,
        cluster,
        &right,
        Some(LEGIT),
    )
    .await
    .expect_err("locked");
    say(
        started,
        &format!(
            "LEGIT agent with the RIGHT code during the lock -> {}",
            status_text(&refused)
        ),
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    let after_cooldown = guess(
        &client,
        &codes,
        EnrolmentOtp::Join,
        cluster,
        &right,
        Some(LEGIT),
    )
    .await;
    say(
        started,
        &format!(
            "LEGIT agent with the RIGHT code 10 s later (cooldown 8 s) -> {}",
            match &after_cooldown {
                Ok(()) => "ENROLLED".to_string(),
                Err(status) => status_text(status),
            }
        ),
    );
    if new {
        after_cooldown.expect("the new build unlocks by itself");
    } else {
        after_cooldown.expect_err("the old build stays locked until a re-mint");
        tokio::time::sleep(Duration::from_secs(25)).await;
        let later = guess(
            &client,
            &codes,
            EnrolmentOtp::Join,
            cluster,
            &right,
            Some(LEGIT),
        )
        .await;
        say(
            started,
            &format!(
                "LEGIT agent again 35 s after the lock -> {}",
                match &later {
                    Ok(()) => "ENROLLED".to_string(),
                    Err(status) => status_text(status),
                }
            ),
        );
        later.expect_err("still locked");
        codes.mint(EnrolmentOtp::Join, cluster, "777777").await;
        say(
            started,
            "an Admin mints a new code (the only way out of the old lock)",
        );
        guess(
            &client,
            &codes,
            EnrolmentOtp::Join,
            cluster,
            "777777",
            Some(LEGIT),
        )
        .await
        .expect("the new code");
        say(started, "LEGIT agent with the new code -> ENROLLED");
        return;
    }

    // --- one peer's flood does not burn the code: a reconnect code, a peer limit of 3 ---
    let server = 0;
    let right = codes.stored_code(EnrolmentOtp::Reconnect, server);
    let mut refusals = 0;
    for n in 0..100 {
        guess(
            &client,
            &codes,
            EnrolmentOtp::Reconnect,
            server,
            &format!("22{n:04}"),
            Some(ATTACKER_C),
        )
        .await
        .expect_err("wrong");
        refusals += 1;
    }
    say(
        started,
        &format!("attacker C sent {refusals} wrong reconnect guesses"),
    );
    say(
        started,
        &format!(
            "row after the flood (attempts, no-timestamp) = {:?}  (only the 3 before its limit reached the code)",
            codes.row(EnrolmentOtp::Reconnect, server).await
        ),
    );
    let blocked = guess(
        &client,
        &codes,
        EnrolmentOtp::Reconnect,
        server,
        &right,
        Some(ATTACKER_C),
    )
    .await
    .expect_err("a stopped peer");
    say(
        started,
        &format!(
            "attacker C with the RIGHT code -> {} (stopped by the peer limit)",
            status_text(&blocked)
        ),
    );
    guess(
        &client,
        &codes,
        EnrolmentOtp::Reconnect,
        server,
        &right,
        Some(LEGIT),
    )
    .await
    .expect("another peer is unaffected and the code is intact");
    say(
        started,
        "LEGIT agent (another peer) with the right code at once -> ENROLLED",
    );
}
