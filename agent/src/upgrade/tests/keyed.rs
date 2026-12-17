//! VEZHA-23 QA-fix batch 2, F9, migrated to scheme v2 by VEZHA-61 slice A: the ENFORCING path of the
//! upgrade, executed end to end.
//!
//! The key set is a parameter of `perform_upgrade_with_policy` (the production default is an empty
//! key set: the legacy flow, unchanged), so these tests run the real function, against a local HTTP
//! listener, with a test key set: a signed update is installed; an unsigned one, a bad bundle,
//! another scope (version, os, arch, hash, expiry), a revoked kid or binary and a plain `http://`
//! URL are refused, BEFORE a single byte is downloaded (the bundle is checked first: v1 judged the
//! signature after the download), and the install is never touched by a refused one.
use super::bundle::{hex, keyset, pub_hex, sk, Spec};
use super::qa::SERIAL;
use super::signing::{KeySet, UpdatePolicy};
use super::*;
use std::sync::atomic::AtomicBool;

fn sha_bytes(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

/// The version of the running build is `CARGO_PKG_VERSION`; this one is newer than any of it.
const NEWER: &str = "999.1.0";

/// The honest spec for `body` as version `version`, for THIS build's platform, valid for an hour.
fn spec_for(body: &[u8], version: &str) -> Spec {
    let run = RunningBuild::current();
    Spec {
        kid: "k1".into(),
        version: version.into(),
        os: run.os,
        arch: run.arch,
        sha: sha_bytes(body),
        expiry: now_unix() + 3600,
    }
}

/// The enforcing policy of the tests: the key `sk(7)` as `k1`; the download may be plain http (the
/// listener is local), except where a test asks for the production transport rule.
fn policy() -> UpdatePolicy {
    UpdatePolicy::from_keys(keyset(&[("k1", &sk(7))])).plaintext_for_tests()
}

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

    /// `perform_upgrade_with_policy`; `after_swap` records instead of restarting the test process
    /// and frees the slot (as a restart would, by ending the process).
    async fn run(
        &self,
        policy: &UpdatePolicy,
        expected_sha: &str,
        version: &str,
        bundle: &str,
        scope: &UpdateScope,
    ) -> Result<(), String> {
        self.run_at(
            policy,
            &self.url.clone(),
            expected_sha,
            version,
            bundle,
            scope,
        )
        .await
    }

    async fn run_at(
        &self,
        policy: &UpdatePolicy,
        url: &str,
        expected_sha: &str,
        version: &str,
        bundle: &str,
        scope: &UpdateScope,
    ) -> Result<(), String> {
        let swapped = self.swapped.clone();
        perform_upgrade_with_policy(
            policy,
            url,
            expected_sha,
            version,
            bundle,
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
/// step ran once.
#[tokio::test]
async fn a_signed_update_in_scope_is_installed() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'S'; 3000];
    let case = Case::new(&body).await;
    let spec = spec_for(&body, NEWER);
    case.run(
        &policy(),
        &hex(&sha_bytes(&body)),
        NEWER,
        &spec.bundle(&sk(7)),
        &UpdateScope::default(),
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
    // with a command that carries the same platform and expiry, a decorated version, a second kid
    let run = RunningBuild::current();
    let decorated = Spec {
        kid: "k2".into(),
        ..spec_for(&body, "999.2.0+b5")
    };
    let two_keys =
        UpdatePolicy::from_keys(keyset(&[("k1", &sk(7)), ("k2", &sk(8))])).plaintext_for_tests();
    let scope = UpdateScope {
        os: Some(run.os.clone()),
        arch: Some(run.arch.clone()),
        expiry_unix: Some(decorated.expiry),
    };
    fs::write(&case.install, b"OLD").unwrap();
    case.run(
        &two_keys,
        &hex(&sha_bytes(&body)),
        "999.2.0+b5",
        &decorated.bundle(&sk(8)),
        &scope,
    )
    .await
    .expect("explicit platform, a decorated version, the second key");
    assert_eq!(fs::read(&case.install).unwrap(), body);
}

/// With a key set, a missing bundle is refused BEFORE anything is downloaded.
#[tokio::test]
async fn with_a_key_set_an_unsigned_update_is_refused_before_the_download() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'U'; 1000];
    let case = Case::new(&body).await;
    let e = case
        .run(
            &policy(),
            &hex(&sha_bytes(&body)),
            NEWER,
            "",
            &UpdateScope::default(),
        )
        .await
        .unwrap_err();
    assert!(e.contains("signed updates required"), "{e}");
    assert_eq!(case.downloads(), 0);
    case.untouched();
}

/// A bad bundle is refused before the download (v2 verifies first; v1 verified after): a signature
/// by another key, a corrupted one, one over other bytes, garbage, a v1-style bare signature, a
/// bundle of another format. Nothing is fetched, the install is untouched, nothing stays beside
/// it, the slot is freed, and the post-install step never runs.
#[tokio::test]
async fn a_bad_bundle_is_refused_before_the_download_and_installs_nothing() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'B'; 2048];
    let case = Case::new(&body).await;
    let spec = spec_for(&body, NEWER);
    let good = spec.bundle(&sk(7));
    let flipped = {
        let at = good.find("\"signature\":\"").unwrap() + "\"signature\":\"".len();
        let mut bytes = good.clone().into_bytes();
        bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
        String::from_utf8(bytes).unwrap()
    };
    assert_ne!(flipped, good);
    let other_bytes = spec_for(b"some other binary", NEWER);
    for (what, bundle) in [
        ("another key", spec.bundle(&sk(8))),
        ("a corrupted signature", flipped),
        (
            "over other bytes",
            other_bytes.json_with(&spec.signature(&sk(7))),
        ),
        ("garbage", "!!!not a bundle!!!".to_string()),
        ("a v1 bare signature", spec.signature(&sk(7))),
        ("format 3", good.replace("\"v\":2", "\"v\":3")),
        (
            "an unknown kid",
            Spec {
                kid: "k9".into(),
                ..spec.clone()
            }
            .bundle(&sk(7)),
        ),
    ] {
        let e = case
            .run(
                &policy(),
                &hex(&sha_bytes(&body)),
                NEWER,
                &bundle,
                &UpdateScope::default(),
            )
            .await
            .unwrap_err();
        assert!(!e.is_empty(), "{what}");
        assert_eq!(
            case.downloads(),
            0,
            "{what}: something was downloaded ({e})"
        );
        case.untouched();
    }
    // and the good one still works afterwards (the slot and the temp name are reusable)
    case.run(
        &policy(),
        &hex(&sha_bytes(&body)),
        NEWER,
        &good,
        &UpdateScope::default(),
    )
    .await
    .expect("the good bundle");
    assert_eq!(fs::read(&case.install).unwrap(), body);
}

/// The scope the bundle claims: a downgrade, a repeat, an unreadable version, another operating
/// system, another architecture, an expired bundle, one that expires now, a version or checksum
/// the command does not offer, and a command that contradicts the bundle are each refused BEFORE
/// the download. The signature is valid in every case: it is the scope that refuses.
#[tokio::test]
async fn an_update_out_of_scope_is_refused_before_anything_is_downloaded() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'D'; 1200];
    let case = Case::new(&body).await;
    let run = RunningBuild::current();
    let sha = hex(&sha_bytes(&body));
    let key = sk(7);
    let base = spec_for(&body, NEWER);
    let none = UpdateScope::default;
    let cases: Vec<(&str, Spec, String, String, UpdateScope)> = vec![
        (
            "a downgrade",
            Spec {
                version: "0.0.1".into(),
                ..base.clone()
            },
            "0.0.1".into(),
            sha.clone(),
            none(),
        ),
        (
            "a repeat of the running version",
            Spec {
                version: run.version.clone(),
                ..base.clone()
            },
            run.version.clone(),
            sha.clone(),
            none(),
        ),
        (
            "an unreadable version",
            Spec {
                version: "not-a-version".into(),
                ..base.clone()
            },
            "not-a-version".into(),
            sha.clone(),
            none(),
        ),
        (
            "another operating system",
            Spec {
                os: "plan9".into(),
                ..base.clone()
            },
            NEWER.into(),
            sha.clone(),
            none(),
        ),
        (
            "another architecture",
            Spec {
                arch: "riscv128".into(),
                ..base.clone()
            },
            NEWER.into(),
            sha.clone(),
            none(),
        ),
        (
            "an expired bundle",
            Spec {
                expiry: now_unix() - 1,
                ..base.clone()
            },
            NEWER.into(),
            sha.clone(),
            none(),
        ),
        (
            "one that expires now",
            Spec {
                expiry: now_unix(),
                ..base.clone()
            },
            NEWER.into(),
            sha.clone(),
            none(),
        ),
        (
            "a version the command does not offer",
            base.clone(),
            "999.1.1".into(),
            sha.clone(),
            none(),
        ),
        (
            "a checksum the command does not offer",
            base.clone(),
            NEWER.into(),
            hex(&sha_bytes(b"other")),
            none(),
        ),
        (
            "a command that names another os",
            base.clone(),
            NEWER.into(),
            sha.clone(),
            UpdateScope {
                os: Some("plan9".into()),
                ..none()
            },
        ),
        (
            "a command that names another expiry",
            base.clone(),
            NEWER.into(),
            sha.clone(),
            UpdateScope {
                expiry_unix: Some(base.expiry + 1),
                ..none()
            },
        ),
    ];
    for (what, spec, version, offered_sha, scope) in cases {
        let e = case
            .run(
                &policy(),
                &offered_sha,
                &version,
                &spec.bundle(&key),
                &scope,
            )
            .await
            .unwrap_err();
        assert!(
            !e.contains("signature verification failed"),
            "{what}: the scope must refuse, not the signature: {e}"
        );
        assert_eq!(
            case.downloads(),
            0,
            "{what}: something was downloaded ({e})"
        );
        case.untouched();
    }
}

/// A revoked kid and a revoked binary are refused before the download, although the signature is
/// genuine.
#[tokio::test]
async fn a_revoked_kid_or_binary_is_refused_before_the_download() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'R'; 700];
    let case = Case::new(&body).await;
    let spec = spec_for(&body, NEWER);
    let key = sk(7);
    let sha = hex(&sha_bytes(&body));
    let revoked_kid =
        UpdatePolicy::from_keys(KeySet::parse(&format!("k1:{}", pub_hex(&key)), "k1", "").unwrap())
            .plaintext_for_tests();
    let e = case
        .run(
            &revoked_kid,
            &sha,
            NEWER,
            &spec.bundle(&key),
            &UpdateScope::default(),
        )
        .await
        .unwrap_err();
    assert!(e.contains("revoked"), "{e}");
    let revoked_sha =
        UpdatePolicy::from_keys(KeySet::parse(&format!("k1:{}", pub_hex(&key)), "", &sha).unwrap())
            .plaintext_for_tests();
    let e = case
        .run(
            &revoked_sha,
            &sha,
            NEWER,
            &spec.bundle(&key),
            &UpdateScope::default(),
        )
        .await
        .unwrap_err();
    assert!(e.contains("deny list"), "{e}");
    assert_eq!(case.downloads(), 0);
    case.untouched();
}

/// With a key set the download URL must be https: a plain `http://` URL (here a local listener,
/// the genuine bundle in hand) is refused with ZERO connections; so is any other scheme. The
/// policy here is the production one (`from_keys` without the test relaxation).
#[tokio::test]
async fn with_a_key_set_a_plain_http_download_url_is_refused_without_a_connection() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'H'; 600];
    let case = Case::new(&body).await;
    let spec = spec_for(&body, NEWER);
    let production = UpdatePolicy::from_keys(keyset(&[("k1", &sk(7))]));
    assert!(production.https_only, "a key set means https only");
    let sha = hex(&sha_bytes(&body));
    for url in [
        case.url.clone(),
        case.url.replace("http://", "HTTP://"),
        "ftp://example.com/agent".to_string(),
        "file:///tmp/agent".to_string(),
        "https://user:pw@127.0.0.1:9/f".to_string(),
        "not a url".to_string(),
    ] {
        let e = case
            .run_at(
                &production,
                &url,
                &sha,
                NEWER,
                &spec.bundle(&sk(7)),
                &UpdateScope::default(),
            )
            .await
            .unwrap_err();
        assert!(
            e.contains("https") || e.contains("invalid download_url") || e.contains("user info"),
            "{url}: {e}"
        );
        assert_eq!(case.downloads(), 0, "{url}: a connection was made");
        case.untouched();
    }
}

/// The bundle signs a hash; the server serves other bytes under it: the download is judged by the
/// signed hash and nothing is installed.
#[tokio::test]
async fn bytes_that_are_not_the_signed_ones_install_nothing() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'M'; 900];
    let case = Case::new(&body).await;
    // the bundle (and the command) are for another binary than the one the server hands out
    let signed_for = spec_for(b"the binary that was signed", NEWER);
    let e = case
        .run(
            &policy(),
            &signed_for.sha_hex(),
            NEWER,
            &signed_for.bundle(&sk(7)),
            &UpdateScope::default(),
        )
        .await
        .unwrap_err();
    assert!(e.starts_with("checksum mismatch"), "{e}");
    assert_eq!(case.downloads(), 1);
    case.untouched();
}

/// The production default is the legacy flow and is unchanged: with an empty key set an update
/// with no signature is installed whatever its scope (a downgrade, another platform, an expired or
/// missing expiry are NOT judged: no key, no scope; a WARN is logged), over plain http as before,
/// and a signature without a key set is refused (the rollout-order trap, TESTING.md `## VEZHA-23
/// fix batch (agent)`).
#[tokio::test]
async fn with_no_key_set_the_legacy_flow_is_unchanged() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'L'; 800];
    let case = Case::new(&body).await;
    let keyless = UpdatePolicy::from_keys(KeySet::default());
    assert!(!keyless.https_only, "no key set, no transport rule");
    let scope = UpdateScope {
        os: Some("plan9".into()),
        arch: Some("riscv128".into()),
        expiry_unix: Some(1),
    };
    case.run(&keyless, &hex(&sha_bytes(&body)), "0.0.1", "", &scope)
        .await
        .expect("legacy: unsigned, no scope judged");
    assert_eq!(fs::read(&case.install).unwrap(), body);
    assert!(case.swapped.load(Ordering::SeqCst));
    // a bundle without a key set: refused, before the download
    fs::write(&case.install, b"OLD").unwrap();
    let before = case.downloads();
    let e = case
        .run(
            &keyless,
            &hex(&sha_bytes(&body)),
            NEWER,
            &spec_for(&body, NEWER).bundle(&sk(7)),
            &UpdateScope::default(),
        )
        .await
        .unwrap_err();
    assert!(e.contains("no embedded update key set"), "{e}");
    assert_eq!(case.downloads(), before);
    assert_eq!(fs::read(&case.install).unwrap(), b"OLD");
}

/// `perform_upgrade_scoped` (what the agent calls) is the policy function with the embedded key
/// set and the real restart: with the empty embedded set and a signature it refuses, the same as
/// the legacy table says. (The success path is not run here: it would restart the test.)
#[tokio::test]
async fn the_agents_entry_point_uses_the_embedded_key_set() {
    let _serial = SERIAL.lock().await;
    let e = perform_upgrade_scoped(
        "http://127.0.0.1:1/f",
        "aa",
        NEWER,
        "{}",
        None,
        &UpdateScope::default(),
    )
    .await
    .unwrap_err();
    // the embedded state decides which refusal: no key set (the shipped build) or, when a build
    // embeds one, the https rule, which comes before anything is fetched
    let enforcing = signing::KeySet::embedded().is_ok_and(|k| k.is_enforcing());
    let wanted = if enforcing {
        "https"
    } else {
        "no embedded update key set"
    };
    assert!(e.to_string().contains(wanted), "{e}");
}

/// TRIPWIRE (a source-text test; it is NOT the only guard of the wiring: the tests above run the
/// policy function end to end. It stays because it is cheap and pins two things no behavioural test
/// can): (1) the agent's entry point `perform_upgrade_scoped` hands the EMBEDDED policy and the
/// real restart to the policy function (a refactor that passes a literal key set or drops the
/// policy would make every test green and the build keyless or key-trusting by accident); (2) the
/// order of the steps inside the policy function: policy, https and bundle before the download,
/// the signed hash compared after it, refusal before the swap.
#[test]
fn tripwire_the_wiring_of_perform_upgrade_scoped() {
    // (read as LF: the markers below are line breaks, and a Windows checkout may hold CRLF)
    let src = include_str!("../../upgrade.rs").replace("\r\n", "\n");
    let function = |signature: &str| -> String {
        let start = src
            .find(signature)
            .unwrap_or_else(|| panic!("the function {signature}"));
        let body = &src[start..];
        let end = body.find("\n}\n").expect("the end of the function");
        body[..end].to_string()
    };
    // (1) the production entry point
    let entry = function("pub async fn perform_upgrade_scoped");
    assert!(
        entry.contains("UpdatePolicy::embedded()"),
        "the entry point must use the embedded policy: {entry}"
    );
    assert!(
        entry.contains("perform_upgrade_with_policy(\n        &policy,"),
        "the entry point must hand the embedded policy over: {entry}"
    );
    assert!(entry.contains("restart_after_swap,"), "{entry}");
    // (2) the order of the steps
    let body = function("pub(crate) async fn perform_upgrade_with_policy");
    let at = |needle: &str| {
        body.find(needle)
            .unwrap_or_else(|| panic!("missing in the function: {needle}"))
    };
    let policy = at("signature_policy(enforcing, signature_b64)?;");
    let https = at("signing::require_https(url)?;");
    let verify = at("signing::verify_offer(");
    let download = at("download_verified(");
    let compare = at("the downloaded binary is not the one the signature covers");
    let swap = at("swap_binary(&install_path, &tmp_path)?;");
    let after = at("after_swap(slot);");
    assert!(
        policy < https && https < verify && verify < download,
        "policy, https and the bundle come before the download"
    );
    assert!(
        download < compare && compare < swap && swap < after,
        "compare the hash, refuse, then swap, then the post-install step"
    );
    assert!(
        body.contains("if policy.https_only {"),
        "the https rule is the policy's"
    );
    // the compared hash is the one the download computed, not the one the cloud claimed
    assert!(body.contains("let actual_sha = download_verified("));
    assert!(body.contains("actual_sha.eq_ignore_ascii_case(&verified.sha256_hex)"));
    // no mention of the embedded constants in the policy function: the key set is a parameter
    assert!(!body.contains("EMBEDDED_KEYS"));
}
