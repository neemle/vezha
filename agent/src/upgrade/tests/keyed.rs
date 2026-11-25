//! VEZHA-23 QA-fix batch 2, F9: the KEYED path of the upgrade, executed end to end.
//!
//! The verifying key used to be `const ""`, so no behavioural test could run the part of
//! `perform_upgrade_scoped` that matters once a key is embedded (the claim before the download,
//! `verify_update_signature` after it, the refusal, the swap only after a good signature). The key
//! is now a parameter of `perform_upgrade_with_key` (the constant stays the production default:
//! an empty key is the legacy flow, unchanged), so these tests run the real function, against a
//! local HTTP listener, with a test key: a signed update is installed; a bad signature, another
//! scope (version, os, arch, hash, expiry) and a missing signature are refused, and the install is
//! never touched by a refused one.
use super::qa::SERIAL;
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::sync::atomic::AtomicBool;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pub_hex(sk: &SigningKey) -> String {
    hex(&sk.verifying_key().to_bytes())
}

fn sha_bytes(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

/// A signature over an explicit claim (what a release signer produces).
fn sign(sk: &SigningKey, version: &str, os: &str, arch: &str, body: &[u8], expiry: u64) -> String {
    let claim = Claim {
        version: version.to_string(),
        os: os.to_string(),
        arch: arch.to_string(),
        expiry_unix: expiry,
    };
    b64(&sk
        .sign(&signed_message(&claim, &sha_bytes(body)))
        .to_bytes())
}

/// One expiry for the whole test process (an hour from the first call): a signature made with it
/// and a scope that carries it must agree, whatever second each of them was made in.
fn valid_until() -> u64 {
    static UNTIL: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *UNTIL.get_or_init(|| now_unix() + 3600)
}

/// The honest signature for `body` as version `version`, for this platform, valid for an hour.
fn sign_ok(sk: &SigningKey, version: &str, body: &[u8]) -> String {
    let run = RunningBuild::current();
    sign(sk, version, &run.os, &run.arch, body, valid_until())
}

fn scope_ok() -> UpdateScope {
    UpdateScope {
        os: None,
        arch: None,
        expiry_unix: Some(valid_until()),
    }
}

/// The version of the running build is `CARGO_PKG_VERSION`; this one is newer than any of it.
const NEWER: &str = "999.1.0";

struct Case {
    _dir: tempfile::TempDir,
    install: PathBuf,
    url: String,
    hits: Arc<AtomicU64>,
    body: Vec<u8>,
    swapped: Arc<AtomicBool>,
}

impl Case {
    async fn new(body: &[u8]) -> Self {
        let served = body.to_vec();
        let (addr, hits) = serve(move |_, s| respond_body(s, served.clone())).await;
        let dir = tempfile::tempdir().unwrap();
        let install = dir.path().join("vezha-agent");
        fs::write(&install, b"OLD").unwrap();
        std::env::set_var("VEZHA_AGENT_INSTALL_PATH", &install);
        Case {
            _dir: dir,
            install,
            url: format!("http://{addr}/f"),
            hits,
            body: body.to_vec(),
            swapped: Arc::new(AtomicBool::new(false)),
        }
    }

    /// `perform_upgrade_with_key` with the test key; `after_swap` records instead of restarting
    /// the test process and frees the slot (as a restart would, by ending the process).
    async fn run(
        &self,
        pubkey: &str,
        expected_sha: &str,
        version: &str,
        sig: &str,
        scope: &UpdateScope,
    ) -> Result<(), String> {
        let swapped = self.swapped.clone();
        perform_upgrade_with_key(
            pubkey,
            &self.url,
            expected_sha,
            version,
            sig,
            Some(self.body.len() as u64),
            scope,
            move |slot| {
                swapped.store(true, Ordering::SeqCst);
                drop(slot);
            },
        )
        .await
        .map_err(|e| e.to_string())
    }

    fn untouched(&self) {
        assert_eq!(
            fs::read(&self.install).unwrap(),
            b"OLD",
            "the install was touched"
        );
        assert!(
            !upgrade_temp_path(&self.install).exists(),
            "a downloaded binary was left next to the install"
        );
        assert!(!self.swapped.load(Ordering::SeqCst), "the swap step ran");
        assert!(UpgradeSlot::take().is_some(), "the slot is free again");
        // `take` above holds the slot until here: it drops at the end of the statement
    }

    fn downloads(&self) -> u64 {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        std::env::remove_var("VEZHA_AGENT_INSTALL_PATH");
    }
}

/// A signed, newer, in-scope, unexpired update is downloaded, verified and installed: the new
/// bytes are at the install path, executable, the temporary file is gone, and the post-install
/// step ran once. This is the path no behavioural test could reach before.
#[tokio::test]
async fn a_signed_update_in_scope_is_installed() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'S'; 3000];
    let sk = key(7);
    let case = Case::new(&body).await;
    let sig = sign_ok(&sk, NEWER, &body);
    case.run(
        &pub_hex(&sk),
        &hex(&sha_bytes(&body)),
        NEWER,
        &sig,
        &scope_ok(),
    )
    .await
    .expect("a good signed update");
    assert_eq!(case.downloads(), 1);
    assert_eq!(fs::read(&case.install).unwrap(), body);
    assert!(!upgrade_temp_path(&case.install).exists());
    assert!(
        case.swapped.load(Ordering::SeqCst),
        "the post-install step ran"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&case.install).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }
    // with an explicit platform equal to the running one, a `v` prefix, build metadata
    let run = RunningBuild::current();
    let scope = UpdateScope {
        os: Some(run.os.clone()),
        arch: Some(run.arch.clone()),
        expiry_unix: Some(now_unix() + 60),
    };
    let sig = sign(
        &sk,
        "v999.2.0+b5",
        &run.os,
        &run.arch,
        &body,
        scope.expiry_unix.unwrap(),
    );
    fs::write(&case.install, b"OLD").unwrap();
    case.run(
        &pub_hex(&sk),
        &hex(&sha_bytes(&body)),
        "v999.2.0+b5",
        &sig,
        &scope,
    )
    .await
    .expect("explicit platform and a decorated version");
    assert_eq!(fs::read(&case.install).unwrap(), body);
}

/// With a key, a missing signature is refused BEFORE anything is downloaded.
#[tokio::test]
async fn with_a_key_an_unsigned_update_is_refused_before_the_download() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'U'; 1000];
    let sk = key(7);
    let case = Case::new(&body).await;
    let e = case
        .run(
            &pub_hex(&sk),
            &hex(&sha_bytes(&body)),
            NEWER,
            "",
            &scope_ok(),
        )
        .await
        .unwrap_err();
    assert!(e.contains("signed updates required"), "{e}");
    assert_eq!(case.downloads(), 0);
    case.untouched();
}

/// The signature is checked AFTER the download, over the hash the download computed: a signature
/// by another key, a corrupted one, one over other bytes, one that is not base64 and one of the
/// wrong length are all refused, the install is untouched, nothing stays beside it, the slot is
/// freed, and the post-install step never runs. Kills "the verify result is ignored" (U27).
#[tokio::test]
async fn a_bad_signature_is_refused_after_the_download_and_installs_nothing() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'B'; 2048];
    let sk = key(7);
    let other = key(8);
    let case = Case::new(&body).await;
    let good = sign_ok(&sk, NEWER, &body);
    let mut flipped = good.clone().into_bytes();
    let mid = flipped.len() / 2;
    flipped[mid] = if flipped[mid] == b'A' { b'B' } else { b'A' };
    let flipped = String::from_utf8(flipped).unwrap();
    for (what, sig) in [
        ("another key", sign_ok(&other, NEWER, &body)),
        ("a corrupted signature", flipped),
        (
            "over other bytes",
            sign_ok(&sk, NEWER, b"some other binary"),
        ),
        ("not base64", "!!!not base64!!!".to_string()),
        ("63 bytes", b64(&[3u8; 63])),
        ("all zero", b64(&[0u8; 64])),
    ] {
        let before = case.downloads();
        let e = case
            .run(
                &pub_hex(&sk),
                &hex(&sha_bytes(&body)),
                NEWER,
                &sig,
                &scope_ok(),
            )
            .await
            .unwrap_err();
        assert!(e.contains("signature verification failed"), "{what}: {e}");
        assert_eq!(
            case.downloads(),
            before + 1,
            "{what}: it was downloaded, then judged"
        );
        case.untouched();
    }
    // and the good one still works afterwards (the slot and the temp name are reusable)
    case.run(
        &pub_hex(&sk),
        &hex(&sha_bytes(&body)),
        NEWER,
        &good,
        &scope_ok(),
    )
    .await
    .expect("the good signature");
    assert_eq!(fs::read(&case.install).unwrap(), body);
}

/// The scope the signature claims: a signature over a DIFFERENT version, os, arch, hash or expiry
/// than the update says is refused, even though each part of the update is individually in scope.
/// Kills the claim being computed from the wrong fields.
#[tokio::test]
async fn a_signature_over_another_scope_is_refused() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'C'; 1500];
    let sk = key(7);
    let case = Case::new(&body).await;
    let run = RunningBuild::current();
    let exp = now_unix() + 3600;
    let scope = UpdateScope {
        os: None,
        arch: None,
        expiry_unix: Some(exp),
    };
    for (what, sig) in [
        (
            "another version",
            sign(&sk, "999.1.1", &run.os, &run.arch, &body, exp),
        ),
        (
            "another os",
            sign(&sk, NEWER, "plan9", &run.arch, &body, exp),
        ),
        (
            "another arch",
            sign(&sk, NEWER, &run.os, "riscv128", &body, exp),
        ),
        (
            "another expiry",
            sign(&sk, NEWER, &run.os, &run.arch, &body, exp + 1),
        ),
        (
            "another hash",
            sign(&sk, NEWER, &run.os, &run.arch, b"not the body", exp),
        ),
        (
            "os and arch swapped",
            sign(&sk, NEWER, &run.arch, &run.os, &body, exp),
        ),
    ] {
        let e = case
            .run(&pub_hex(&sk), &hex(&sha_bytes(&body)), NEWER, &sig, &scope)
            .await
            .unwrap_err();
        assert!(e.contains("signature verification failed"), "{what}: {e}");
        case.untouched();
    }
    // the same signature is fine for the scope it was made for
    let sig = sign(&sk, NEWER, &run.os, &run.arch, &body, exp);
    case.run(&pub_hex(&sk), &hex(&sha_bytes(&body)), NEWER, &sig, &scope)
        .await
        .expect("its own scope");
}

/// The cheap refusals of a signed update are made BEFORE the download (nothing is fetched): a
/// downgrade, a repeat, an unreadable version, another operating system, another architecture, an
/// expired signature, one that expires now, and none at all. The signature is valid in every
/// case: it is the scope that refuses. Kills "the claim is never computed" (U28).
#[tokio::test]
async fn an_update_out_of_scope_is_refused_before_anything_is_downloaded() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'D'; 1200];
    let sk = key(7);
    let case = Case::new(&body).await;
    let run = RunningBuild::current();
    let exp = now_unix() + 3600;
    let sha = hex(&sha_bytes(&body));
    let sig_for = |version: &str, os: &str, arch: &str, expiry: u64| {
        sign(&sk, version, os, arch, &body, expiry)
    };
    let current = run.version.clone();
    let cases: Vec<(&str, String, UpdateScope, String)> = vec![
        (
            "a downgrade",
            "0.0.1".to_string(),
            UpdateScope {
                os: None,
                arch: None,
                expiry_unix: Some(exp),
            },
            sig_for("0.0.1", &run.os, &run.arch, exp),
        ),
        (
            "a repeat of the running version",
            current.clone(),
            UpdateScope {
                os: None,
                arch: None,
                expiry_unix: Some(exp),
            },
            sig_for(&current, &run.os, &run.arch, exp),
        ),
        (
            "an unreadable version",
            "not-a-version".to_string(),
            UpdateScope {
                os: None,
                arch: None,
                expiry_unix: Some(exp),
            },
            sig_for("not-a-version", &run.os, &run.arch, exp),
        ),
        (
            "another operating system",
            NEWER.to_string(),
            UpdateScope {
                os: Some("plan9".into()),
                arch: None,
                expiry_unix: Some(exp),
            },
            sig_for(NEWER, "plan9", &run.arch, exp),
        ),
        (
            "another architecture",
            NEWER.to_string(),
            UpdateScope {
                os: None,
                arch: Some("riscv128".into()),
                expiry_unix: Some(exp),
            },
            sig_for(NEWER, &run.os, "riscv128", exp),
        ),
        (
            "an expired signature",
            NEWER.to_string(),
            UpdateScope {
                os: None,
                arch: None,
                expiry_unix: Some(1),
            },
            sig_for(NEWER, &run.os, &run.arch, 1),
        ),
        (
            "one that expires now",
            NEWER.to_string(),
            UpdateScope {
                os: None,
                arch: None,
                expiry_unix: Some(now_unix()),
            },
            sig_for(NEWER, &run.os, &run.arch, now_unix()),
        ),
        (
            "no expiry at all",
            NEWER.to_string(),
            UpdateScope::default(),
            sig_for(NEWER, &run.os, &run.arch, exp),
        ),
    ];
    for (what, version, scope, sig) in cases {
        let e = case
            .run(&pub_hex(&sk), &sha, &version, &sig, &scope)
            .await
            .unwrap_err();
        assert!(
            !e.contains("signature verification failed"),
            "{what}: the scope must refuse before the signature: {e}"
        );
        assert_eq!(
            case.downloads(),
            0,
            "{what}: something was downloaded ({e})"
        );
        case.untouched();
    }
}

/// A malformed key (the day somebody embeds a bad constant) fails closed: the update is refused
/// after the download and nothing is installed; and the checksum of the download is still checked
/// first.
#[tokio::test]
async fn a_malformed_key_or_a_wrong_checksum_installs_nothing() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'M'; 900];
    let sk = key(7);
    let case = Case::new(&body).await;
    let sig = sign_ok(&sk, NEWER, &body);
    for bad_key in ["zz".to_string(), "abcd".to_string(), hex(&[1u8; 31])] {
        let e = case
            .run(&bad_key, &hex(&sha_bytes(&body)), NEWER, &sig, &scope_ok())
            .await
            .unwrap_err();
        assert!(e.contains("signature verification failed"), "{e}");
        case.untouched();
    }
    let e = case
        .run(
            &pub_hex(&sk),
            &hex(&sha_bytes(b"other")),
            NEWER,
            &sig,
            &scope_ok(),
        )
        .await
        .unwrap_err();
    assert!(e.starts_with("checksum mismatch"), "{e}");
    case.untouched();
}

/// The production default is the legacy flow and is unchanged: with an empty key an update with no
/// signature is installed whatever its scope (a downgrade, another platform, an expired or missing
/// expiry are NOT judged: no key, no scope), and a signature without a key is refused (the
/// rollout-order trap, TESTING.md `## VEZHA-23 fix batch (agent)`).
#[tokio::test]
async fn with_no_key_the_legacy_flow_is_unchanged() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'L'; 800];
    let case = Case::new(&body).await;
    assert_eq!(
        SIGNING_PUBKEY_HEX, "",
        "the production default embeds no key"
    );
    let scope = UpdateScope {
        os: Some("plan9".into()),
        arch: Some("riscv128".into()),
        expiry_unix: Some(1),
    };
    case.run("", &hex(&sha_bytes(&body)), "0.0.1", "", &scope)
        .await
        .expect("legacy: unsigned, no scope judged");
    assert_eq!(fs::read(&case.install).unwrap(), body);
    assert!(case.swapped.load(Ordering::SeqCst));
    // a signature without a key: refused, before the download
    fs::write(&case.install, b"OLD").unwrap();
    let before = case.downloads();
    let e = case
        .run(
            "",
            &hex(&sha_bytes(&body)),
            NEWER,
            &sign_ok(&key(7), NEWER, &body),
            &scope_ok(),
        )
        .await
        .unwrap_err();
    assert!(e.contains("no embedded signing pubkey"), "{e}");
    assert_eq!(case.downloads(), before);
    assert_eq!(fs::read(&case.install).unwrap(), b"OLD");
}

/// `perform_upgrade_scoped` (what the agent calls) is the keyed function with the production
/// constant and the real restart: with the empty constant and a signature it refuses, the same
/// as the legacy table says. (The success path is not run here: it would restart the test.)
#[tokio::test]
async fn the_agents_entry_point_uses_the_embedded_constant() {
    let _serial = SERIAL.lock().await;
    let e = perform_upgrade_scoped(
        "http://127.0.0.1:1/f",
        "aa",
        NEWER,
        "c2ln",
        None,
        &scope_ok(),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("no embedded signing pubkey"), "{e}");
}
