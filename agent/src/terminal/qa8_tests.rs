//! VEZHA-23 agent fix batch, independent QA round (branch `run8-agent-qa`): the docker-exec guard
//! against REAL `HostConfig` JSON, captured with `docker inspect --format '{{json .HostConfig}}'`
//! from throw-away containers (`docker create`, never started, removed afterwards) of Docker
//! Desktop 29.9.3 (cgroup v2, `CgroupnsMode: private`). The fixture is
//! `qa8_real_hostconfigs.json`: one entry per container, named `okN_*` (an ordinary container)
//! or `badN_*` (a dangerous one). The `ok` entries must be ALLOWED, the `bad` ones REFUSED.
//!
//! Tests named `pinned_*` document what the guard does today and is questionable (findings of
//! `rust-backend/TESTING.md ## VEZHA-23 fix batch (agent) QA (independent)`).

use super::exec_guard::host_config_danger;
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

/// FINDING (medium, usability): an ordinary container that bind-mounts `/etc/localtime` or
/// `/etc/hosts` read-only (two of the commonest options in compose files) is refused, because the
/// deny-list takes everything UNDER `/etc` and ignores the `ro` option. Per the owner's list
/// (`/etc`), not a bug of the batch; recorded so that the decision is made knowingly. Flip when
/// the list is narrowed (`/etc/shadow`, `/etc/ssh`, ... or read-only sources allowed).
#[test]
fn pinned_finding_a_read_only_etc_localtime_bind_makes_an_ordinary_container_unreachable() {
    let fx = fixtures();
    for name in ["ok10_localtime", "ok11_etc_hosts"] {
        let why = host_config_danger(&fx[name]).expect("refused today");
        assert!(why.contains("/etc"), "{why}");
    }
}

/// FINDING (medium, platform dependent): on a cgroup v1 daemon `docker inspect` reports
/// `CgroupnsMode: host` for a container created WITHOUT any cgroup flag, because the daemon's
/// default there is `host` (Docker docs, `docker run --cgroupns`: "default: the daemon's
/// default-cgroupns-mode; private on cgroup v2, host on cgroup v1"). The guard refuses `host`, so
/// on such a daemon (RHEL/CentOS 8, Ubuntu 20.04, Debian 10, Amazon Linux 2 and anything booted
/// with `systemd.unified_cgroup_hierarchy=0`) `docker exec` into EVERY container is refused.
/// This test feeds the guard a v1-style HostConfig (an ordinary container whose `CgroupnsMode`
/// reads `host`, the value that `--cgroupns host` really produces: `bad5_cgroupns_host`) and pins
/// the refusal. Not reproducible with a real v1 daemon on this machine (Docker Desktop is v2).
#[test]
fn pinned_finding_cgroup_v1_default_makes_every_container_look_like_cgroupns_host() {
    let fx = fixtures();
    // the real values on this (v2) daemon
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
        let why = host_config_danger(&hc).expect("refused today");
        assert!(why.contains("CgroupnsMode"), "{name}: {why}");
    }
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
