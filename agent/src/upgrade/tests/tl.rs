//! The TL review of VEZHA-225: what an interrupted or a failed upgrade leaves next to the install.
#[cfg(unix)]
use super::qa::SERIAL;
use super::*;

/// A crash during the download leaves `<install>.new` (up to the size cap) that nothing reads
/// again; the start-up sweeps it, and only it.
#[test]
fn the_start_up_sweeps_the_leftover_of_an_interrupted_upgrade_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let install = dir.path().join("vezha-agent");
    fs::write(&install, b"INSTALLED").unwrap();
    let leftover = upgrade_temp_path(&install);
    assert_eq!(leftover, dir.path().join("vezha-agent.new"));
    let neighbour = dir.path().join("vezha-agent.old");
    fs::write(&neighbour, b"previous").unwrap();

    // nothing to sweep: false, the install is untouched
    assert!(!sweep_stale_download(&install));
    assert_eq!(fs::read(&install).unwrap(), b"INSTALLED");

    // a half-written download is removed; the install and its neighbours stay
    fs::write(&leftover, vec![b'x'; 100_000]).unwrap();
    assert!(sweep_stale_download(&install));
    assert!(!leftover.exists());
    assert_eq!(fs::read(&install).unwrap(), b"INSTALLED");
    assert_eq!(fs::read(&neighbour).unwrap(), b"previous");
    assert!(
        !sweep_stale_download(&install),
        "and a second sweep finds none"
    );
}

/// A link left at the name is removed as a link; what it points to is not touched.
#[cfg(unix)]
#[test]
fn the_sweep_removes_a_link_at_the_temp_name_and_never_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let install = dir.path().join("vezha-agent");
    fs::write(&install, b"INSTALLED").unwrap();
    let target = dir.path().join("precious");
    fs::write(&target, b"do not touch").unwrap();
    std::os::unix::fs::symlink(&target, upgrade_temp_path(&install)).unwrap();

    assert!(sweep_stale_download(&install));
    assert!(fs::symlink_metadata(upgrade_temp_path(&install)).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"do not touch");
}

/// The download is good (the hash is the pinned one) but the swap fails: no verified-looking binary
/// stays next to the install, the installed one is as it was, and the way is free for the next
/// command. The swap is made to fail by a directory standing at the install path (a rename of a
/// file onto a directory is refused).
#[cfg(unix)]
#[tokio::test]
async fn a_swap_that_fails_leaves_no_downloaded_binary_and_frees_the_slot() {
    let _serial = SERIAL.lock().await;
    let body = vec![b'N'; 2048];
    let served = body.clone();
    let (addr, hits) = serve(move |_, s| respond_body(s, served.clone())).await;
    let dir = tempfile::tempdir().unwrap();
    // the install is a directory (so `exists()` holds and the swap cannot rename onto it)
    let install = dir.path().join("vezha-agent");
    fs::create_dir(&install).unwrap();
    std::env::set_var("VEZHA_AGENT_INSTALL_PATH", &install);
    let tmp = upgrade_temp_path(&install);
    let url = format!("http://{addr}/f");

    let e = perform_upgrade(&url, &sha_hex(&body), "9.9.9", "", Some(2048))
        .await
        .unwrap_err();
    assert_eq!(hits.load(Ordering::SeqCst), 1, "the download happened: {e}");
    assert!(
        !e.to_string().contains("checksum") && !e.to_string().contains("already running"),
        "the failure is the swap: {e}"
    );
    assert!(install.is_dir(), "the install path is as it was");
    assert!(
        !tmp.exists(),
        "the verified download was left next to the install after a failed swap"
    );

    // the slot is free: the next command gets as far as the download again
    let e = perform_upgrade(&url, &sha_hex(&body), "9.9.9", "", Some(2048))
        .await
        .unwrap_err();
    assert!(!e.to_string().contains("already running"), "{e}");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(!tmp.exists());
    std::env::remove_var("VEZHA_AGENT_INSTALL_PATH");
}

/// A `.new` beside another file is not ours: the sweep looks only beside the install it is given.
#[test]
fn the_sweep_looks_only_beside_the_install_it_is_given() {
    let dir = tempfile::tempdir().unwrap();
    let ours = dir.path().join("vezha-agent");
    let other = dir.path().join("other-tool");
    fs::write(&ours, b"a").unwrap();
    fs::write(&other, b"b").unwrap();
    fs::write(upgrade_temp_path(&other), b"half").unwrap();
    assert!(!sweep_stale_download(&ours));
    assert!(upgrade_temp_path(&other).exists());
}
