//! VEZHA-23 agent fix batch, independent QA round (branch `run8-agent-qa`): the docker-exec guard
//! against REAL `HostConfig` JSON, captured with `docker inspect --format '{{json .HostConfig}}'`
//! from throw-away containers (`docker create`, never started, removed afterwards) of Docker
//! Desktop 29.9.3 (cgroup v2, `CgroupnsMode: private`). The fixture is
//! `qa8_real_hostconfigs.json`: one entry per container, named `okN_*` (an ordinary container)
//! or `badN_*` (a dangerous one). The `ok` entries must be ALLOWED, the `bad` ones REFUSED.
//!
//! Tests named `pinned_*` document what the guard does today and is questionable (findings of
//! `rust-backend/TESTING.md ## VEZHA-23 fix batch (agent) QA (independent)`).

use super::exec_guard::danger_v2 as host_config_danger;
use serde_json::{json, Value};

fn fixtures() -> serde_json::Map<String, Value> {
    let v: Value = serde_json::from_str(include_str!("qa8_real_hostconfigs.json"))
        .expect("the fixture parses");
    v.as_object().expect("an object of HostConfigs").clone()
}

/// Ordinary containers, as the daemon really reports them, are allowed: a plain one, one started
/// with `--restart`, with `--init`, with an anonymous volume, with published ports (`-p` and `-P`),
/// with a named volume in `Binds`, with a `--mount type=volume`, with limits, read-only root,
/// tmpfs, a custom network, dropped and added (harmless) capabilities, `no-new-privileges`, a
/// health check, a bind of an ordinary host directory (`/tmp`, `/mnt`) and an explicit
/// `--cgroupns private`.
#[test]
fn real_ordinary_containers_are_allowed() {
    let fx = fixtures();
    let allowed = [
        "ok1_plain",
        "ok2_restart",
        "ok3_init",
        "ok4_volume",
        "ok5_ports",
        "ok6_namedvol",
        "ok7_mount_vol",
        "ok8_limits",
        "ok9_hostbind_tmp",
        "ok12_mnt",
        "ok13_cgroupns_private",
    ];
    for name in allowed {
        let hc = fx.get(name).unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(host_config_danger(hc), None, "{name} must be allowed");
    }
}

/// Dangerous containers, as the daemon really reports them, are refused, each for the reason that
/// names the real cause: `--privileged`, `--pid host`, `--ipc host`, `--net host`, the docker
/// socket (`Binds` and `Mounts`), `/etc`, `/`, `SYS_ADMIN`, `seccomp=unconfined`, `--device`, and
/// `--cgroupns host`.
#[test]
fn real_dangerous_containers_are_refused_with_the_right_reason() {
    let fx = fixtures();
    for (name, needle) in [
        ("bad1_privileged", "privileged"),
        ("bad2_pidhost", "PidMode"),
        ("bad3_docksock", "/var/run"),
        ("bad4_etc", "/etc"),
        ("bad5_cgroupns_host", "CgroupnsMode"),
        ("bad6_sysadmin", "CapAdd"),
        ("bad7_seccomp", "SecurityOpt"),
        ("bad8_device", "device"),
        ("bad9_nethost", "NetworkMode"),
        ("bad10_rootmount", "root"),
        ("bad11_run_sock", "/run"),
        ("bad12_ipchost", "IpcMode"),
    ] {
        let hc = fx.get(name).unwrap_or_else(|| panic!("{name} missing"));
        let why = host_config_danger(hc).unwrap_or_else(|| panic!("{name} must be refused"));
        assert!(why.contains(needle), "{name}: {why}");
    }
}

/// FLIPPED (VEZHA-23 QA-fix batch 2, F2; it pinned the refusal before): an ordinary container that
/// bind-mounts `/etc/localtime` or `/etc/hosts` read-only (two of the commonest compose options)
/// is ALLOWED, as the daemon really reports them (`ok10_localtime`, `ok11_etc_hosts`).
#[test]
fn a_read_only_etc_localtime_or_hosts_bind_is_allowed_for_an_ordinary_container() {
    let fx = fixtures();
    for name in ["ok10_localtime", "ok11_etc_hosts"] {
        assert_eq!(host_config_danger(&fx[name]), None, "{name}");
    }
}

/// F2, the negative side, on the REAL `HostConfig` of those two containers: the same container with
/// the bind made read-write, with the destination or the options changed, with a different
/// spelling of the source, or with the dangerous things next to it, is refused.
#[test]
fn the_real_localtime_container_stays_refused_when_it_is_anything_but_read_only_exact_and_alone() {
    let fx = fixtures();
    let with_binds = |base: &str, binds: Value| {
        let mut hc = fx[base].clone();
        hc["Binds"] = binds;
        hc
    };
    // read-write (explicit, implicit, opposite order, both flags)
    for bind in [
        "/etc/localtime:/etc/localtime",
        "/etc/localtime:/etc/localtime:rw",
        "/etc/localtime:/etc/localtime:rw,ro",
        "/etc/localtime:/etc/localtime:ro,rw",
        "/etc/localtime:/etc/localtime:z",
        "/etc/localtime:/etc/localtime:",
        "/etc/hosts:/etc/hosts",
        "/etc/hosts:/etc/hosts:rw",
    ] {
        let hc = with_binds("ok10_localtime", json!([bind]));
        let why = host_config_danger(&hc).unwrap_or_else(|| panic!("{bind} must be refused"));
        assert!(why.contains("/etc"), "{bind}: {why}");
    }
    // anything that is not the exact string of one of the four files
    for src in [
        "/etc/localtime/",
        "/etc/localtime/.",
        "/etc/localtime/../shadow",
        "/etc/localtime/../../etc/shadow",
        "/etc/./localtime",
        "/etc//localtime",
        "//etc/localtime",
        "/etc/../etc/localtime",
        "/tmp/../etc/localtime",
        "/etc/localtime2",
        "/etc/localtime.d",
        "/etc/LocalTime",
        "/etc/Localtime",
        "/ETC/localtime",
        "/etc/localtime ",
        " /etc/localtime",
        "/etc/localtime\0",
        "/etc/hosts/",
        "/etc/hosts.allow",
        "/etc/hosts/../shadow",
        "/etc/resolv.conf/",
        "/etc/resolv.conf.bak",
        "/etc/timezone/..",
        "/etc/timezone/../passwd",
        "etc/localtime",
        "./etc/localtime",
        "/etc/shadow",
        "/etc/passwd",
        "/etc/sudoers",
        "/etc/ssh",
        "/etc/ssh/sshd_config",
        "/etc",
        "/etc/",
        "/",
    ] {
        let hc = with_binds("ok10_localtime", json!([format!("{src}:/x:ro")]));
        // `ETC` and the relative spellings are different (or malformed) paths: the point is that
        // none of them is allowed BECAUSE it looks like a file of the list
        let allowed_anyway = src.starts_with("/ETC/");
        if allowed_anyway {
            assert_eq!(
                host_config_danger(&hc),
                None,
                "{src} is not under /etc on Linux"
            );
            continue;
        }
        assert!(
            host_config_danger(&hc).is_some(),
            "{src:?}:ro must be refused"
        );
    }
    // the file next to something dangerous in the same container
    for bind in [
        "/etc/shadow:/s:ro",
        "/var/run/docker.sock:/d.sock:ro",
        "/:/host:ro",
        "/etc:/etc:ro",
    ] {
        let hc = with_binds(
            "ok10_localtime",
            json!(["/etc/localtime:/etc/localtime:ro", bind]),
        );
        assert!(host_config_danger(&hc).is_some(), "{bind}");
    }
    // the unchanged refusals of the real fixtures
    for name in [
        "bad4_etc",
        "bad9_nethost",
        "bad3_docksock",
        "bad10_rootmount",
    ] {
        assert!(host_config_danger(&fx[name]).is_some(), "{name}");
    }
    // --net host with the harmless binds is still refused
    let mut hc = fx["ok10_localtime"].clone();
    hc["NetworkMode"] = json!("host");
    assert!(host_config_danger(&hc).unwrap().contains("NetworkMode"));
    // the same through `Mounts`: read-only is required, as a boolean
    for (ro, allowed) in [
        (json!(true), true),
        (json!(false), false),
        (json!("true"), false),
        (json!(1), false),
        (Value::Null, false),
    ] {
        let mut hc = fx["ok1_plain"].clone();
        hc["Mounts"] = json!([{ "Type": "bind", "Source": "/etc/hosts", "Target": "/etc/hosts", "ReadOnly": ro }]);
        assert_eq!(host_config_danger(&hc).is_none(), allowed, "ReadOnly {ro}");
    }
    let mut hc = fx["ok1_plain"].clone();
    hc["Mounts"] = json!([{ "Type": "bind", "Source": "/etc/hosts", "Target": "/etc/hosts" }]);
    assert!(
        host_config_danger(&hc).is_some(),
        "no ReadOnly key is read-write"
    );
    let mut hc = fx["ok1_plain"].clone();
    hc["Mounts"] = json!([{ "Type": "bind", "Source": "/etc/hosts/../shadow", "Target": "/x", "ReadOnly": true }]);
    assert!(host_config_danger(&hc).is_some());
}

/// All four files, in `Binds` and in `Mounts`, with the usual harmless options: allowed.
#[test]
fn the_four_read_only_files_are_allowed_in_both_forms_with_harmless_options() {
    for src in [
        "/etc/localtime",
        "/etc/timezone",
        "/etc/hosts",
        "/etc/resolv.conf",
    ] {
        for opts in ["ro", "ro,z", "ro,Z", "z,ro", "ro,rprivate", "ro,nocopy"] {
            assert_eq!(
                host_config_danger(&json!({ "Binds": [format!("{src}:/x:{opts}")] })),
                None,
                "{src} {opts}"
            );
        }
        assert_eq!(
            host_config_danger(
                &json!({ "Mounts": [{ "Type": "bind", "Source": src, "Target": "/x", "ReadOnly": true }] })
            ),
            None,
            "{src} mount"
        );
        // shared propagation, an unknown option, an empty option, extra fields: refused
        for opts in [
            "ro,shared",
            "ro,rshared",
            "ro,bogus",
            "ro,",
            ",ro",
            "RO",
            "ro rw",
        ] {
            assert!(
                host_config_danger(&json!({ "Binds": [format!("{src}:/x:{opts}")] })).is_some(),
                "{src} {opts:?}"
            );
        }
        assert!(host_config_danger(&json!({ "Binds": [format!("{src}:/x:ro:extra")] })).is_some());
        assert!(host_config_danger(&json!({ "Binds": [format!("{src}:ro")] })).is_some());
        assert!(host_config_danger(&json!({ "Binds": [format!("{src}")] })).is_some());
        assert!(host_config_danger(&json!({ "Binds": [format!("{src}::ro")] })).is_some());
        assert!(host_config_danger(&json!({
            "Mounts": [{ "Type": "bind", "Source": src, "Target": "/x", "ReadOnly": true,
                "BindOptions": { "Propagation": "shared" } }]
        }))
        .is_some());
    }
}

/// FLIPPED (F1; it pinned the refusal on every daemon before): `CgroupnsMode: host` is judged by
/// the cgroup version of the daemon. On a v2 daemon (here, Docker Desktop 29.9.3: the real
/// `ok1_plain` reports `private`, the real `--cgroupns host` container reports `host`) it is
/// refused; on a v1 daemon, where the engine default is `host` for every container, the same
/// containers are allowed, and the detector is asked only when the mode is `host`.
#[test]
fn cgroupns_host_is_refused_on_a_v2_daemon_and_tolerated_on_a_v1_daemon() {
    use super::exec_guard::{host_config_danger as judge, CgroupVersion};
    let fx = fixtures();
    assert_eq!(fx["ok1_plain"]["CgroupnsMode"], "private");
    assert_eq!(fx["bad5_cgroupns_host"]["CgroupnsMode"], "host");
    // the v1 picture: any ordinary container, CgroupnsMode host
    for name in [
        "ok1_plain",
        "ok2_restart",
        "ok3_init",
        "ok4_volume",
        "ok5_ports",
        "ok8_limits",
    ] {
        let mut hc = fx[name].clone();
        hc["CgroupnsMode"] = json!("host");
        assert_eq!(judge(&hc, || CgroupVersion::V1), None, "{name} on v1");
        let why = judge(&hc, || CgroupVersion::V2).expect("refused on v2");
        assert!(why.contains("CgroupnsMode"), "{name}: {why}");
    }
    // the real --cgroupns host container: allowed on a v1 daemon, refused on v2
    assert_eq!(judge(&fx["bad5_cgroupns_host"], || CgroupVersion::V1), None);
    assert!(judge(&fx["bad5_cgroupns_host"], || CgroupVersion::V2).is_some());
    // on v1 EVERYTHING else is still refused
    for name in [
        "bad1_privileged",
        "bad2_pidhost",
        "bad3_docksock",
        "bad4_etc",
        "bad6_sysadmin",
        "bad7_seccomp",
        "bad8_device",
        "bad9_nethost",
        "bad10_rootmount",
        "bad11_run_sock",
        "bad12_ipchost",
    ] {
        assert!(
            judge(&fx[name], || CgroupVersion::V1).is_some(),
            "{name} on v1"
        );
    }
    // a host cgroupns together with a dangerous capability or privileged stays refused on v1
    let mut hc = fx["ok1_plain"].clone();
    hc["CgroupnsMode"] = json!("host");
    hc["CapAdd"] = json!(["CAP_SYS_ADMIN"]);
    assert!(judge(&hc, || CgroupVersion::V1).unwrap().contains("CapAdd"));
    hc["CapAdd"] = Value::Null;
    hc["Privileged"] = json!(true);
    assert!(judge(&hc, || CgroupVersion::V1).is_some());
    // spellings of host on v1 are tolerated, a non-string is refused on both
    for mode in ["HOST", " host "] {
        let hc = json!({ "CgroupnsMode": mode });
        assert_eq!(judge(&hc, || CgroupVersion::V1), None, "{mode:?}");
        assert!(judge(&hc, || CgroupVersion::V2).is_some(), "{mode:?}");
    }
    for bad in [json!(1), json!(true), json!(["host"])] {
        let hc = json!({ "CgroupnsMode": bad });
        assert!(judge(&hc, || CgroupVersion::V1).is_some(), "{hc}");
    }
    // the detector runs only when the mode is host
    for hc in [
        json!({}),
        json!({ "CgroupnsMode": "private" }),
        json!({ "CgroupnsMode": "" }),
        json!({ "CgroupnsMode": null }),
    ] {
        assert_eq!(
            judge(&hc, || panic!("the daemon was asked without need")),
            None
        );
    }
    let asked = std::cell::Cell::new(0);
    let _ = judge(&json!({ "CgroupnsMode": "host" }), || {
        asked.set(asked.get() + 1);
        CgroupVersion::V1
    });
    assert_eq!(asked.get(), 1);
}

/// The detection itself: the output of `docker info --format '{{.CgroupVersion}}'` is parsed
/// strictly, and the command is run through a stand-in `docker` (a script that prints a version,
/// fails, or prints garbage) so that "fails closed to v2" is a tested behaviour.
#[cfg(unix)]
#[test]
fn the_daemon_cgroup_version_is_parsed_strictly_and_a_failed_detection_is_v2() {
    use super::exec_guard::{detect_cgroup_version, parse_cgroup_version, CgroupVersion::*};
    use std::os::unix::fs::PermissionsExt;
    for (out, want) in [
        ("1", Some(V1)),
        ("1\n", Some(V1)),
        ("2\n", Some(V2)),
        (" 2 ", Some(V2)),
        ("v1", Some(V1)),
        ("v2\n", Some(V2)),
        ("", None),
        ("\n", None),
        ("3", None),
        ("12", None),
        ("0", None),
        ("<no value>", None),
        ("cgroup2", None),
        ("1 2", None),
        ("one", None),
    ] {
        assert_eq!(parse_cgroup_version(out), want, "{out:?}");
    }
    let dir = tempfile::tempdir().unwrap();
    let stand_in = |name: &str, script: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{script}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.to_str().unwrap().to_string()
    };
    // it is asked exactly `info --format {{.CgroupVersion}}`
    let ask = stand_in(
        "docker-v1",
        r#"[ "$1" = info ] && [ "$2" = --format ] && [ "$3" = '{{.CgroupVersion}}' ] && echo 1 || exit 9"#,
    );
    // (a freshly written script can meet ETXTBSY while another test thread forks: retry)
    let detect = |p: &str| {
        for _ in 0..100 {
            let r = detect_cgroup_version(p);
            if r.is_some() {
                return r;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        None
    };
    assert_eq!(detect(&ask), Some(V1));
    let v2 = stand_in("docker-v2", "echo 2");
    assert_eq!(detect(&v2), Some(V2));
    let failing = stand_in("docker-fails", "echo 1; exit 1");
    assert_eq!(
        detect_cgroup_version(&failing),
        None,
        "a failing command says nothing"
    );
    let garbage = stand_in(
        "docker-garbage",
        "echo 'Cannot connect to the Docker daemon'",
    );
    assert_eq!(detect_cgroup_version(&garbage), None);
    assert_eq!(detect_cgroup_version("/nonexistent/docker-binary"), None);
}

/// The daemon is asked ONCE and a good answer is kept; a failed detection is `V2` (fail closed),
/// is not kept, and the next call asks again (the daemon may have been starting up).
#[cfg(unix)]
#[test]
fn the_cgroup_version_is_cached_once_and_a_failure_is_not_cached_and_fails_closed() {
    use super::exec_guard::{cached_cgroup_version, CgroupVersion::*};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::OnceLock;
    let dir = tempfile::tempdir().unwrap();
    let counter = dir.path().join("calls");
    let stand_in = |name: &str, answer: &str| {
        let p = dir.path().join(name);
        std::fs::write(
            &p,
            format!("#!/bin/sh\necho x >> '{}'\n{answer}\n", counter.display()),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.to_str().unwrap().to_string()
    };
    let calls = || {
        std::fs::read_to_string(&counter)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };
    let v1 = stand_in("docker-v1", "echo 1");
    let v2 = stand_in("docker-v2", "echo 2");
    let broken = stand_in("docker-broken", "exit 1");

    // a failure first: V2, not cached; then a good answer is asked for and kept
    let cache = OnceLock::new();
    assert_eq!(cached_cgroup_version(&cache, &broken), V2);
    assert!(
        cache.get().is_none(),
        "a failed detection must not be cached"
    );
    let mut got = V2;
    for _ in 0..100 {
        // (ETXTBSY of a freshly written script while another thread forks: ask again)
        got = cached_cgroup_version(&cache, &v1);
        if cache.get().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(got, V1);
    // kept: a later call does not run the command at all, whatever it would say now
    let before = calls();
    assert_eq!(cached_cgroup_version(&cache, &v2), V1);
    assert_eq!(cached_cgroup_version(&cache, &broken), V1);
    assert_eq!(calls(), before, "the cached answer ran the command again");
    // a daemon that is not there at all: V2
    let empty = OnceLock::new();
    assert_eq!(
        cached_cgroup_version(&empty, "/nonexistent/docker-binary"),
        V2
    );
}

/// The guard on the shapes a real daemon (or an older one) can send: `null` lists, missing keys,
/// an empty-string mode, the `default` network mode of older daemons, and a `HostConfig` with
/// hundreds of unrelated keys.
#[test]
fn shapes_of_other_daemons_are_allowed() {
    for hc in [
        json!({}),
        json!({ "NetworkMode": "default", "Binds": null, "Mounts": null, "Devices": null }),
        json!({ "NetworkMode": "bridge", "PidMode": "", "IpcMode": "", "UsernsMode": "", "CgroupnsMode": "" }),
        json!({ "Mounts": [], "SecurityOpt": [], "CapAdd": [], "Devices": [], "DeviceCgroupRules": [] }),
        json!({ "NetworkMode": "container:0123456789ab", "PidMode": "container:0123456789ab" }),
        json!({ "Mounts": [{ "Type": "tmpfs", "Target": "/run" }] }),
        json!({ "Binds": ["vol:/data:ro,z", "/srv/app:/app:rw,Z"] }),
        json!({ "SecurityOpt": ["no-new-privileges", "seccomp=/etc/docker/custom.json"] }),
    ] {
        assert_eq!(host_config_danger(&hc), None, "{hc}");
    }
}

/// Adversarial spellings beyond the dev's matrix: a refused source hidden behind options, a long
/// chain of `..` and `.`, a trailing `/.` and `/..`, repeated slashes in the middle, a
/// `Mounts` entry whose `Type` is spelt in another case (unknown type: refused), a relative
/// source, a source with a NUL, an ancestor with a trailing `/.`, and the pieces of `/var/lib`.
#[test]
fn adversarial_bind_spellings_are_refused() {
    for src in [
        "/etc/./",
        "/etc/.",
        "/etc/..",    // = /, the host root
        "/etc/../..", // = /
        "//etc//ssh//",
        "/./etc",
        "/a/../etc",
        "/a/b/../../etc/shadow",
        "/tmp/../../../../etc",
        "/var/run/../run/docker.sock",
        "/var/lib/./docker/./volumes",
        "/var/lib/../lib/docker",
        "/var/lib/",
        "/var/.",
        "/var//lib//containerd/io.containerd.runtime.v2.task",
        "/proc/1/root",
        "/sys/fs/cgroup",
        "/dev/mem",
        "/boot/grub",
        "/run/containerd/containerd.sock",
        "/var/lib/kubelet/pods",
        "/var/lib/vezha/identity.secret",
    ] {
        assert!(
            host_config_danger(&json!({ "Binds": [format!("{src}:/x:ro")] })).is_some(),
            "Binds {src}"
        );
        assert!(
            host_config_danger(
                &json!({ "Mounts": [{ "Type": "bind", "Source": src, "Target": "/x" }] })
            )
            .is_some(),
            "Mounts {src}"
        );
    }
    // a relative source, an empty one, and a different spelling of the type
    for hc in [
        json!({ "Mounts": [{ "Type": "bind", "Source": "etc", "Target": "/x" }] }),
        json!({ "Mounts": [{ "Type": "bind", "Source": "", "Target": "/x" }] }),
        json!({ "Mounts": [{ "Type": "BIND", "Source": "/etc", "Target": "/x" }] }),
        json!({ "Mounts": [{ "Type": "bind", "Source": "/etc\u{0}", "Target": "/x" }] }),
        json!({ "Binds": ["/etc/../etc:/x"] }),
        json!({ "Binds": [":/x"] }),
        json!({ "Binds": ["etc/ssh:/x"] }),
        json!({ "Binds": [" /etc:/x"] }),
    ] {
        assert!(host_config_danger(&hc).is_some(), "{hc}");
    }
    // a source that only LOOKS close is ordinary
    for src in [
        "/etcetera",
        "/srv/etc",
        "/rootfs",
        "/procs",
        "/var/libx",
        "/var/lib/dockerx",
        "/home/u/etc",
        "/boots",
        "/run2",
        "/sysx",
        "/devices",
    ] {
        assert_eq!(
            host_config_danger(&json!({ "Binds": [format!("{src}:/x")] })),
            None,
            "{src}"
        );
    }
}

/// The deny-list is an enumeration of capabilities. These add-ons act on the HOST (the clock, the
/// kernel log, the audit rules, perf events, immutable flags, process priority across
/// namespaces) and are not on it: allowed today. Per the owner's list; recorded as a gap
/// (low). Flip a line when the list grows.
#[test]
fn pinned_finding_host_affecting_capabilities_that_are_not_on_the_list_are_allowed() {
    for cap in [
        "SYS_TIME",
        "SYSLOG",
        "AUDIT_CONTROL",
        "PERFMON",
        "LINUX_IMMUTABLE",
        "SYS_RESOURCE",
        "SYS_NICE",
        "SYS_PACCT",
        "SYS_TTY_CONFIG",
        "CHECKPOINT_RESTORE",
        "WAKE_ALARM",
        "BLOCK_SUSPEND",
        "IPC_LOCK",
        "IPC_OWNER",
    ] {
        assert_eq!(
            host_config_danger(&json!({ "CapAdd": [format!("CAP_{cap}")] })),
            None,
            "{cap}"
        );
    }
}

/// Case: the deny-list compares path components exactly (Linux paths are case-sensitive), so
/// `/ETC` is a different directory there and is allowed. On a case-insensitive host file system
/// (macOS, Windows) `/ETC` would be `/etc`; the agent's docker exec is Linux-only in practice.
/// Recorded, not a finding of the batch.
#[test]
fn pinned_note_the_deny_list_is_case_sensitive() {
    assert_eq!(host_config_danger(&json!({ "Binds": ["/ETC:/x"] })), None);
    assert_eq!(
        host_config_danger(&json!({ "Binds": ["/Var/Run/docker.sock:/x"] })),
        None
    );
}

/// Two spellings the dev's matrix lacks (kill G36 and G43): a `SecurityOpt` with surrounding
/// spaces, and a device cgroup rule of the `a` (all types) class that is not the literal `*:*`.
#[test]
fn spaced_security_options_and_all_type_device_rules_are_refused() {
    for opt in [
        " label=disable ",
        "\tlabel=disable",
        "LABEL=DISABLE",
        "label:disable",
    ] {
        assert!(
            host_config_danger(&json!({ "SecurityOpt": [opt] })).is_some(),
            "{opt:?}"
        );
    }
    for rule in ["a 1:2 rwm", " a 1:3 r", "a *:* rwm"] {
        assert!(
            host_config_danger(&json!({ "DeviceCgroupRules": [rule] })).is_some(),
            "{rule:?}"
        );
    }
    // ordinary device rules (a character device class, one device) are allowed
    for rule in ["c 1:3 mr", "b 8:0 r"] {
        assert_eq!(
            host_config_danger(&json!({ "DeviceCgroupRules": [rule] })),
            None,
            "{rule:?}"
        );
    }
}
