//! The `docker exec` guard: is `docker exec` into a container, as the container is configured, a
//! shell on the host? (Finding G of the security review, TASK-040; rewritten in the VEZHA-23 fix
//! batch, item 5.)
//!
//! The input is the `HostConfig` object of `docker inspect`. Anything that cannot be read as
//! expected is treated as dangerous (fail closed), and so is every field that is present with a
//! type it should not have. This is defence in depth: the host `TerminalStart` already gives a root
//! shell (finding C, an owner decision), so the guard only keeps `docker exec` from being a way
//! around that decision's controls.
//!
//! What the predicate refuses:
//!
//! * `Privileged`.
//! * `PidMode`, `IpcMode`, `UTSMode`, `NetworkMode`, `UsernsMode` and `CgroupnsMode` equal to
//!   `host`. (`container:<id>` is not refused: it joins another container, not the host.)
//!   **`CgroupnsMode: host` depends on the daemon** (VEZHA-23 QA-fix batch 2, F1): on a cgroup v1
//!   daemon the engine's default is a host cgroup namespace, `docker inspect` then reports `host`
//!   for EVERY container, and refusing it would break every `docker exec` there. The guard asks
//!   the daemon once (`docker info --format '{{.CgroupVersion}}'`, see [`daemon_cgroup_version`]):
//!   on a v1 daemon `CgroupnsMode: host` is tolerated (a host cgroup namespace alone is not a host
//!   shell: using it needs `SYS_ADMIN` or `privileged`, both refused below), on a v2 daemon it is
//!   refused (there it is an explicit `--cgroupns host`). When the version cannot be determined
//!   (the command fails, podman, unexpected output) the guard fails closed to the v2 rule.
//! * Bind mounts of the HOST: see below; the only exceptions under `/etc` are four files, read-only
//!   (F2, [`READ_ONLY_ETC_FILES`]).
//! * Host paths in `Binds` and in `Mounts` (type `bind`, and the `device` option of a `volume`
//!   mount): the SOURCE is normalised (repeated and trailing slashes, `.`, `..`) and compared by
//!   path COMPONENT against [`DENIED`]. A source is refused when it is one of the denied
//!   directories, lies under one, or is an ANCESTOR of one (`/`, `/var`, `/var/lib`: mounting it
//!   contains the denied directory). The comparison is by component, never by string prefix, so
//!   `/etc/`, `//etc`, `/etc/../etc`, `/etc/ssh` and `/etc/ssh/..` are the same as `/etc`, while
//!   `/etcetera` and `/srv/etc` are not.
//!   **Exception (F2):** `/etc/localtime`, `/etc/timezone`, `/etc/hosts` and `/etc/resolv.conf`
//!   (two of the commonest compose options) may be bind-mounted READ-ONLY: the source must be
//!   exactly that string (no `..`, no `.`, no trailing or repeated slash, no other spelling: those
//!   are judged like any path under `/etc` and refused), and the bind must be read-only (`:ro`,
//!   `ReadOnly: true`); a read-write mount of the same file is refused. Nothing else changes: `/etc`
//!   itself, any other file under it, `/` and `/var/run/docker.sock` stay refused.
//! * `SecurityOpt` that disables confinement: any value with `unconfined` (`seccomp=unconfined`,
//!   `apparmor=unconfined`, `systempaths=unconfined`; `:` or `=` as the separator), `label=disable`
//!   and the SELinux `spc_t` type.
//! * `CapAdd` of `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `SYS_RAWIO`, `NET_ADMIN`,
//!   `DAC_READ_SEARCH`, `SYS_BOOT`, `MAC_ADMIN`, `MAC_OVERRIDE`, `BPF` or `ALL` (with or without
//!   the `CAP_` prefix, any case).
//! * `Devices` (any entry) and a `DeviceCgroupRules` entry that allows every device.
//!
//! Known limits (documented, not fixed): symbolic links on the host are not resolved (only the
//! well-known `/var/run` alias is listed); a NAMED volume created with a `device` driver option is
//! invisible in the `HostConfig` of the container (only its `Mounts` `device` option, if the mount
//! carries one, is seen); `VolumesFrom` is not followed; and the check runs before the exec, so a
//! container re-created between the two is not covered (time of check).

use serde_json::Value;
use std::sync::OnceLock;

/// The cgroup version of the container daemon, as far as the guard needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CgroupVersion {
    V1,
    V2,
}

/// `docker info --format '{{.CgroupVersion}}'` prints `1` or `2` (podman's own field reads `v1` /
/// `v2`); anything else is `None`.
pub(super) fn parse_cgroup_version(output: &str) -> Option<CgroupVersion> {
    match output.trim() {
        "1" | "v1" => Some(CgroupVersion::V1),
        "2" | "v2" => Some(CgroupVersion::V2),
        _ => None,
    }
}

/// Asks the daemon (`<docker_cmd> info --format '{{.CgroupVersion}}'`). `None` if the command
/// cannot be run, fails, or prints something unexpected.
pub(super) fn detect_cgroup_version(docker_cmd: &str) -> Option<CgroupVersion> {
    let out = std::process::Command::new(docker_cmd)
        .args(["info", "--format", "{{.CgroupVersion}}"])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_cgroup_version(&String::from_utf8_lossy(&out.stdout))
}

/// The daemon's cgroup version, detected ONCE per process and cached; fails closed to
/// [`CgroupVersion::V2`] (the stricter rule: `CgroupnsMode: host` refused) when it cannot be
/// determined. A failed detection is NOT cached (the daemon may be starting up): the next exec asks
/// again, and only a successful answer is kept.
pub(super) fn daemon_cgroup_version(docker_cmd: &str) -> CgroupVersion {
    static DETECTED: OnceLock<CgroupVersion> = OnceLock::new();
    cached_cgroup_version(&DETECTED, docker_cmd)
}

/// [`daemon_cgroup_version`] over an explicit cache (the tests give each case its own).
pub(super) fn cached_cgroup_version(
    cache: &OnceLock<CgroupVersion>,
    docker_cmd: &str,
) -> CgroupVersion {
    if let Some(v) = cache.get() {
        return *v;
    }
    match detect_cgroup_version(docker_cmd) {
        Some(v) => *cache.get_or_init(|| v),
        None => CgroupVersion::V2,
    }
}

/// Host files that may be bind-mounted READ-ONLY although they lie under the denied `/etc`
/// (compared as the EXACT string of the source).
const READ_ONLY_ETC_FILES: &[&str] = &[
    "/etc/localtime",
    "/etc/timezone",
    "/etc/hosts",
    "/etc/resolv.conf",
];

/// The comma-separated options of a `Binds` entry that a read-only file bind may carry besides
/// `ro` (SELinux relabel and private propagation: nothing that widens access).
const RO_BIND_OPTIONS: &[&str] = &[
    "ro", "z", "Z", "private", "rprivate", "slave", "rslave", "nocopy",
];

/// Is `opts` (`ro,z`) a list of known harmless options that includes `ro` and not `rw`?
fn read_only_bind_options(opts: &str) -> bool {
    let list: Vec<&str> = opts.split(',').collect();
    list.contains(&"ro") && list.iter().all(|o| RO_BIND_OPTIONS.contains(o))
}

/// Directories whose contents or control give a root shell or the credentials of the host, as
/// path components of an absolute path.
const DENIED: &[&[&str]] = &[
    &["etc"],
    &["root"],
    &["proc"],
    &["sys"],
    &["dev"],
    &["boot"],
    &["run"],
    // the usual alias of /run (a symlink on every current distribution; not resolved here)
    &["var", "run"],
    &["var", "lib", "docker"],
    &["var", "lib", "containerd"],
    &["var", "lib", "kubelet"],
    // the agent's own identity and data
    &["var", "lib", "vezha"],
];

/// `CapAdd` values that are refused (upper case, without the `CAP_` prefix).
const DANGEROUS_CAPS: &[&str] = &[
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_PTRACE",
    "SYS_RAWIO",
    "NET_ADMIN",
    "DAC_READ_SEARCH",
    "SYS_BOOT",
    "MAC_ADMIN",
    "MAC_OVERRIDE",
    "BPF",
    "ALL",
];

/// The components of an absolute path after lexical normalisation: `//` and `.` vanish, `..` pops
/// (and stays at the root, as in `/..`). `None` if `path` is not absolute or contains a NUL.
fn components(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    Some(out)
}

/// Why a host path must not be bind-mounted into a container that is exec'd into, or `None`.
fn denied_host_path(path: &str) -> Option<String> {
    let Some(comps) = components(path) else {
        return Some(format!("host path {path:?} is not an absolute path"));
    };
    if comps.is_empty() {
        return Some("the host root / is mounted".to_string());
    }
    for denied in DENIED {
        // equal or UNDER the denied directory (`/etc`, `/etc/ssh`) or an ANCESTOR of it (`/var`)
        if comps.starts_with(denied) || denied.starts_with(&comps) {
            return Some(format!(
                "host path {path:?} is, contains or lies under /{}",
                denied.join("/")
            ));
        }
    }
    None
}

/// The source of a `Binds` entry (`src:dst[:opts]`): a named volume is fine, an absolute path is
/// judged, anything else is malformed and refused.
fn denied_bind(bind: &str) -> Option<String> {
    let parts: Vec<&str> = bind.split(':').collect();
    let source = parts[0];
    if source.is_empty() {
        return Some(format!("bind {bind:?} has no source"));
    }
    // F2: exactly `<file>:<absolute destination>:<options with ro>`; every other spelling (and a
    // read-write one) falls through to the path judgement below, which refuses it
    if READ_ONLY_ETC_FILES.contains(&source)
        && parts.len() == 3
        && parts[1].starts_with('/')
        && read_only_bind_options(parts[2])
    {
        return None;
    }
    if source.starts_with('/') {
        return denied_host_path(source);
    }
    if source.contains('/') {
        // neither a volume name nor an absolute path
        return Some(format!(
            "bind source {source:?} is neither a volume name nor an absolute path"
        ));
    }
    None
}

/// `null` or absent is "none"; an array is its items; anything else is unreadable.
fn list<'a>(hc: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match hc.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a.as_slice()),
        Some(_) => Err(format!("HostConfig.{key} is not a list")),
    }
}

/// The host SOURCE of a `bind` mount (or of an entry with no Type): the path judgement, except
/// that one of [`READ_ONLY_ETC_FILES`] is allowed when the mount is read-only (`ReadOnly: true`,
/// a boolean) and does not ask for a propagation other than a private or slave one.
fn denied_mount_source(obj: &serde_json::Map<String, Value>, src: &str) -> Option<String> {
    if READ_ONLY_ETC_FILES.contains(&src)
        && obj.get("ReadOnly") == Some(&Value::Bool(true))
        && match obj.get("BindOptions").and_then(|b| b.get("Propagation")) {
            None | Some(Value::Null) => true,
            Some(Value::String(p)) => {
                ["", "private", "rprivate", "slave", "rslave"].contains(&p.as_str())
            }
            Some(_) => false,
        }
    {
        return None;
    }
    denied_host_path(src)
}

fn denied_mount(m: &Value) -> Option<String> {
    let Some(obj) = m.as_object() else {
        return Some("a HostConfig.Mounts entry is not an object".to_string());
    };
    let kind = match obj.get("Type") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Some("a mount has a Type that is not a string".to_string()),
    };
    match kind {
        "bind" => match obj.get("Source").and_then(|v| v.as_str()) {
            Some(src) if !src.is_empty() => denied_mount_source(obj, src),
            _ => Some("a bind mount has no readable Source".to_string()),
        },
        "volume" => {
            // a `local` volume mounted with `device=/some/host/path,o=bind`
            let device = obj
                .get("VolumeOptions")
                .and_then(|v| v.get("DriverConfig"))
                .and_then(|v| v.get("Options"))
                .and_then(|v| v.get("device"))
                .and_then(|v| v.as_str());
            match device {
                Some(d) if d.starts_with('/') => denied_host_path(d),
                _ => None,
            }
        }
        // a Type missing from the entry: judge a host-looking Source anyway
        "" => match obj.get("Source").and_then(|v| v.as_str()) {
            Some(src) if src.starts_with('/') => denied_mount_source(obj, src),
            _ => None,
        },
        "tmpfs" | "npipe" | "cluster" | "image" => None,
        other => Some(format!("a mount of the unknown type {other:?}")),
    }
}

fn denied_mode(hc: &Value, key: &str) -> Option<String> {
    match hc.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.trim().eq_ignore_ascii_case("host") {
                Some(format!("{key} is host"))
            } else {
                None
            }
        }
        Some(_) => Some(format!("HostConfig.{key} is not a string")),
    }
}

fn denied_security_opt(opt: &str) -> Option<String> {
    // `seccomp=unconfined` and the older `seccomp:unconfined` are the same option
    let o = opt.trim().to_ascii_lowercase().replacen(':', "=", 1);
    if o.contains("unconfined") {
        return Some(format!("SecurityOpt {opt:?} disables a confinement"));
    }
    if o == "label=disable" {
        return Some("SecurityOpt label=disable turns SELinux separation off".to_string());
    }
    if o.contains("spc_t") {
        return Some("SecurityOpt selects the SELinux super-privileged type".to_string());
    }
    None
}

/// Why `docker exec` into a container with this `HostConfig` is a host shell, or `None`.
///
/// `cgroup` tells the cgroup version of the daemon; it is called at most once, and only when the
/// `HostConfig` says `CgroupnsMode: host` (so an ordinary exec runs no extra command). See the
/// module doc, F1.
pub(super) fn host_config_danger(
    hc: &Value,
    cgroup: impl FnOnce() -> CgroupVersion,
) -> Option<String> {
    if !hc.is_object() {
        return Some("HostConfig is not a JSON object".to_string());
    }
    match hc.get("Privileged") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Some("the container is privileged".to_string()),
        Some(_) => return Some("HostConfig.Privileged is not a boolean".to_string()),
    }
    for k in ["PidMode", "NetworkMode", "IpcMode", "UTSMode", "UsernsMode"] {
        if let Some(why) = denied_mode(hc, k) {
            return Some(why);
        }
    }
    // F1: a host cgroup namespace is the engine default on a cgroup v1 daemon, an explicit choice
    // on v2. (A non-string value is refused on both.)
    match hc.get("CgroupnsMode") {
        Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("host") => {
            if cgroup() == CgroupVersion::V2 {
                return Some("CgroupnsMode is host (cgroup v2 daemon)".to_string());
            }
        }
        _ => {
            if let Some(why) = denied_mode(hc, "CgroupnsMode") {
                return Some(why);
            }
        }
    }

    let binds = match list(hc, "Binds") {
        Ok(a) => a,
        Err(e) => return Some(e),
    };
    for b in binds {
        match b.as_str() {
            Some(s) => {
                if let Some(why) = denied_bind(s) {
                    return Some(why);
                }
            }
            None => return Some("a HostConfig.Binds entry is not a string".to_string()),
        }
    }
    let mounts = match list(hc, "Mounts") {
        Ok(a) => a,
        Err(e) => return Some(e),
    };
    for m in mounts {
        if let Some(why) = denied_mount(m) {
            return Some(why);
        }
    }

    let opts = match list(hc, "SecurityOpt") {
        Ok(a) => a,
        Err(e) => return Some(e),
    };
    for o in opts {
        match o.as_str() {
            Some(s) => {
                if let Some(why) = denied_security_opt(s) {
                    return Some(why);
                }
            }
            None => return Some("a HostConfig.SecurityOpt entry is not a string".to_string()),
        }
    }

    let caps = match list(hc, "CapAdd") {
        Ok(a) => a,
        Err(e) => return Some(e),
    };
    for cap in caps {
        let Some(s) = cap.as_str() else {
            return Some("a HostConfig.CapAdd entry is not a string".to_string());
        };
        let up = s.trim().to_ascii_uppercase();
        let name = up.strip_prefix("CAP_").unwrap_or(&up);
        if DANGEROUS_CAPS.contains(&name) {
            return Some(format!("CapAdd {s:?} is a host-level capability"));
        }
    }

    match list(hc, "Devices") {
        Ok([]) => {}
        Ok(_) => return Some("a host device is passed into the container".to_string()),
        Err(e) => return Some(e),
    }
    let rules = match list(hc, "DeviceCgroupRules") {
        Ok(a) => a,
        Err(e) => return Some(e),
    };
    for r in rules {
        match r.as_str() {
            // `a *:* rwm`: every device
            Some(s) if s.trim_start().starts_with("a ") || s.contains("*:*") => {
                return Some("a device cgroup rule allows every device".to_string())
            }
            Some(_) => {}
            None => {
                return Some("a HostConfig.DeviceCgroupRules entry is not a string".to_string())
            }
        }
    }
    None
}

/// [`host_config_danger`] on a cgroup v2 daemon (the tests' form of the predicate: no command is
/// run to ask the daemon).
#[cfg(test)]
pub(super) fn danger_v2(hc: &Value) -> Option<String> {
    host_config_danger(hc, || CgroupVersion::V2)
}

/// [`danger_v2`] as a yes / no.
#[cfg(test)]
pub(super) fn host_config_is_dangerous(hc: &Value) -> bool {
    danger_v2(hc).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bind_refused(source: &str) -> bool {
        host_config_is_dangerous(&json!({ "Binds": [format!("{source}:/x")] }))
    }

    fn mount_refused(source: &str) -> bool {
        host_config_is_dangerous(&json!({
            "Mounts": [{ "Type": "bind", "Source": source, "Target": "/x" }]
        }))
    }

    /// Normalisation by component: every spelling of a denied directory is refused. Planted
    /// failure: compare by `starts_with` of the raw string (the old `"/etc:"`), or drop the `..`
    /// handling: several of these are accepted.
    #[test]
    fn every_spelling_of_a_denied_source_is_refused() {
        for source in [
            "/",
            "//",
            "///",
            "/.",
            "/..",
            "/../..",
            "/etc",
            "/etc/",
            "//etc",
            "/etc//",
            "/./etc",
            "/etc/.",
            "/etc/./ssh",
            "/etc/ssh",
            "/etc/ssh/",
            "/etc/ssh/..",
            "/etc/shadow",
            "/etc/../etc",
            "/tmp/../etc",
            "/usr/../etc/ssh",
            "/srv/../../etc",
            "/root",
            "/root/",
            "/root/.ssh",
            "/root/.ssh/",
            "/root/.ssh/authorized_keys",
            "/var/lib/docker",
            "/var/lib/docker/",
            "/var/lib/docker/volumes/x/_data",
            "/var/lib//docker",
            "/var/lib/containerd",
            "/var/lib/kubelet/pods",
            "/var/lib/vezha",
            "/var/lib/vezha/identity.secret",
            "/var/run",
            "/var/run/",
            "/var/run/docker.sock",
            "/var//run//docker.sock",
            "/run",
            "/run/",
            "/run/docker.sock",
            "/run/containerd/containerd.sock",
            "/proc",
            "/proc/1/root",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/sda",
            "/dev/",
            "/boot",
            "/boot/grub",
            // ancestors of denied directories contain them
            "/var",
            "/var/",
            "/var/lib",
            "/var/lib/",
        ] {
            assert!(bind_refused(source), "Binds {source}");
            assert!(mount_refused(source), "Mounts {source}");
        }
    }

    /// And the look-alikes that are NOT under a denied directory stay allowed (the comparison is
    /// by component, not by string prefix).
    #[test]
    fn look_alikes_and_ordinary_sources_are_allowed() {
        for source in [
            "/etcetera",
            "/etc2/ssh",
            "/srv/etc",
            "/srv/etc/ssh",
            "/data",
            "/data/etc",
            "/home/app/.ssh",
            "/home/user",
            "/rootfs",
            "/root-dir",
            "/procfs",
            "/sysfs",
            "/devices",
            "/booted",
            "/runtime",
            "/running/x",
            "/var/log",
            "/var/log/nginx",
            "/var/www",
            "/var/lib/app",
            "/var/lib/docker2",
            "/var/lib/dockerd",
            "/var/runtime",
            "/var/lib/vezha2",
            "/srv/app/data",
            "/opt/app",
            "/tmp",
            "/usr/share/zoneinfo",
            "/srv/../data",
            "/srv/etc/../data",
            "/data/./x//y/",
        ] {
            assert!(!bind_refused(source), "Binds {source} was refused");
            assert!(!mount_refused(source), "Mounts {source} was refused");
        }
        // named volumes, with options
        for bind in [
            "vezha-vol:/var/lib/app",
            "data:/data:ro",
            "my_vol.1:/x:rw,z",
        ] {
            assert!(
                !host_config_is_dangerous(&json!({ "Binds": [bind] })),
                "{bind}"
            );
        }
    }

    /// Malformed binds and mounts fail closed.
    #[test]
    fn malformed_binds_and_mounts_are_refused() {
        for bind in [":/x", "", "./etc:/x", "etc/ssh:/x", "../etc:/x", "a/b:/x"] {
            assert!(
                host_config_is_dangerous(&json!({ "Binds": [bind] })),
                "{bind:?}"
            );
        }
        assert!(host_config_is_dangerous(&json!({ "Binds": [42] })));
        assert!(host_config_is_dangerous(&json!({ "Binds": "/etc:/x" })));
        assert!(host_config_is_dangerous(&json!({ "Binds": { "a": "b" } })));
        assert!(host_config_is_dangerous(&json!({ "Mounts": ["/etc"] })));
        assert!(host_config_is_dangerous(
            &json!({ "Mounts": [{ "Type": "bind" }] })
        ));
        assert!(host_config_is_dangerous(
            &json!({ "Mounts": [{ "Type": "bind", "Source": "" }] })
        ));
        assert!(host_config_is_dangerous(
            &json!({ "Mounts": [{ "Type": "bind", "Source": "rel/dir" }] })
        ));
        assert!(host_config_is_dangerous(
            &json!({ "Mounts": [{ "Type": 7, "Source": "/data" }] })
        ));
        assert!(host_config_is_dangerous(
            &json!({ "Mounts": [{ "Type": "weird", "Source": "/data" }] })
        ));
        assert!(host_config_is_dangerous(
            &json!({ "Mounts": { "Type": "bind" } })
        ));
        // a NUL in the source
        assert!(bind_refused("/data\0/x"));
        // not an object at all
        for v in [json!(null), json!("x"), json!([]), json!(3)] {
            assert!(host_config_is_dangerous(&v), "{v}");
        }
    }

    /// The structured mounts: bind sources are judged like `Binds`; volumes, tmpfs and a mount
    /// with no Type but a host path behave; a local volume with a `device` option is a host path.
    #[test]
    fn mounts_of_every_type_are_inspected() {
        assert!(host_config_is_dangerous(&json!({
            "Mounts": [{ "Type": "bind", "Source": "/", "Target": "/host", "ReadOnly": false }]
        })));
        assert!(host_config_is_dangerous(&json!({
            "Mounts": [{ "Type": "bind", "Source": "/var/run/docker.sock", "Target": "/s" }]
        })));
        // second entry is the bad one
        assert!(host_config_is_dangerous(&json!({
            "Mounts": [
                { "Type": "bind", "Source": "/srv/app", "Target": "/app" },
                { "Type": "bind", "Source": "/etc/ssh/", "Target": "/ssh" }
            ]
        })));
        // no Type, host-looking Source
        assert!(host_config_is_dangerous(
            &json!({ "Mounts": [{ "Source": "/root/.ssh" }] })
        ));
        // a volume mounted over a host directory
        assert!(host_config_is_dangerous(&json!({
            "Mounts": [{ "Type": "volume", "Source": "v", "Target": "/x",
                "VolumeOptions": { "DriverConfig": { "Name": "local",
                    "Options": { "type": "none", "o": "bind", "device": "/" } } } }]
        })));
        assert!(host_config_is_dangerous(&json!({
            "Mounts": [{ "Type": "volume", "VolumeOptions": { "DriverConfig": {
                "Options": { "device": "//etc/./ssh" } } } }]
        })));
        // allowed
        assert!(!host_config_is_dangerous(&json!({
            "Mounts": [
                { "Type": "bind", "Source": "/srv/app", "Target": "/app" },
                { "Type": "volume", "Source": "data", "Target": "/data" },
                { "Type": "volume", "Source": "data2", "Target": "/d2",
                  "VolumeOptions": { "DriverConfig": { "Options": { "device": "/srv/data" } } } },
                { "Type": "tmpfs", "Target": "/tmp" }
            ]
        })));
    }

    /// Item 5, the four former `pinned_defect_*` groups as positive refusals, field by field.
    #[test]
    fn disabled_security_options_dangerous_caps_devices_and_modes_are_refused() {
        for opt in [
            "seccomp=unconfined",
            "seccomp:unconfined",
            "SECCOMP=Unconfined",
            "apparmor=unconfined",
            "apparmor:unconfined",
            "systempaths=unconfined",
            "label=disable",
            "label:disable",
            "label=type:spc_t",
        ] {
            assert!(
                host_config_is_dangerous(&json!({ "SecurityOpt": [opt] })),
                "{opt}"
            );
        }
        for cap in [
            "SYS_ADMIN",
            "CAP_SYS_ADMIN",
            "sys_admin",
            "Cap_Sys_Admin",
            " SYS_ADMIN ",
            "SYS_MODULE",
            "CAP_SYS_MODULE",
            "SYS_PTRACE",
            "SYS_RAWIO",
            "NET_ADMIN",
            "DAC_READ_SEARCH",
            "SYS_BOOT",
            "MAC_ADMIN",
            "MAC_OVERRIDE",
            "BPF",
            "ALL",
            "all",
            "CAP_ALL",
        ] {
            assert!(
                host_config_is_dangerous(&json!({ "CapAdd": [cap] })),
                "{cap}"
            );
            // among harmless ones
            assert!(
                host_config_is_dangerous(&json!({ "CapAdd": ["CHOWN", cap, "NET_BIND_SERVICE"] })),
                "{cap}"
            );
        }
        assert!(host_config_is_dangerous(&json!({
            "Devices": [{ "PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda", "CgroupPermissions": "rwm" }]
        })));
        assert!(host_config_is_dangerous(&json!({ "Devices": [{}] })));
        assert!(host_config_is_dangerous(
            &json!({ "DeviceCgroupRules": ["a *:* rwm"] })
        ));
        assert!(host_config_is_dangerous(
            &json!({ "DeviceCgroupRules": ["c 1:3 rmw", "c *:* m"] })
        ));
        for k in [
            "PidMode",
            "NetworkMode",
            "IpcMode",
            "UTSMode",
            "UsernsMode",
            "CgroupnsMode",
        ] {
            for v in ["host", "HOST", " host "] {
                assert!(host_config_is_dangerous(&json!({ k: v })), "{k}={v}");
            }
        }
        assert!(host_config_is_dangerous(&json!({ "Privileged": true })));
        // present with a wrong type: fail closed
        for hc in [
            json!({ "Privileged": "true" }),
            json!({ "PidMode": 1 }),
            json!({ "CapAdd": "SYS_ADMIN" }),
            json!({ "CapAdd": [1] }),
            json!({ "SecurityOpt": "seccomp=unconfined" }),
            json!({ "SecurityOpt": [true] }),
            json!({ "Devices": "/dev/sda" }),
            json!({ "DeviceCgroupRules": [1] }),
        ] {
            assert!(host_config_is_dangerous(&hc), "{hc}");
        }
    }

    /// What stays allowed, with the decisions that moved relative to the QA's pinned defects
    /// written down: `no-new-privileges=false` is the Docker default, `DAC_OVERRIDE`, `SYS_CHROOT`
    /// and `MKNOD` are in Docker's DEFAULT capability set (adding them changes nothing), and
    /// joining another container's PID namespace is lateral, not a host shell.
    #[test]
    fn an_ordinary_container_is_allowed_and_so_are_the_decided_non_defects() {
        assert!(!host_config_is_dangerous(&json!({})));
        assert!(!host_config_is_dangerous(&json!({
            "Privileged": false,
            "NetworkMode": "bridge",
            "PidMode": "",
            "IpcMode": "private",
            "UTSMode": "",
            "UsernsMode": "",
            "CgroupnsMode": "private",
            "Binds": null,
            "Mounts": null,
            "CapAdd": null,
            "SecurityOpt": null,
            "Devices": [],
            "DeviceCgroupRules": null,
        })));
        assert!(!host_config_is_dangerous(&json!({
            "Binds": ["/srv/app/data:/data", "vezha-vol:/var/lib/app:ro"],
            "CapAdd": ["NET_BIND_SERVICE", "CHOWN", "SETUID", "KILL"],
            "SecurityOpt": ["no-new-privileges:true", "seccomp=/etc/docker/profile.json"],
            "NetworkMode": "container:abcdef",
            "IpcMode": "shareable",
        })));
        for opt in [
            "no-new-privileges=false",
            "no-new-privileges:false",
            "label=level:s0:c1,c2",
        ] {
            assert!(
                !host_config_is_dangerous(&json!({ "SecurityOpt": [opt] })),
                "{opt}"
            );
        }
        for cap in ["DAC_OVERRIDE", "SYS_CHROOT", "MKNOD", "NET_RAW", "SYS_NICE"] {
            assert!(
                !host_config_is_dangerous(&json!({ "CapAdd": [cap] })),
                "{cap}"
            );
        }
        assert!(!host_config_is_dangerous(
            &json!({ "PidMode": "container:abcdef" })
        ));
        assert!(!host_config_is_dangerous(
            &json!({ "DeviceCgroupRules": ["c 1:3 rmw"] })
        ));
    }

    /// Property style: a denied source stays denied under any decoration the path syntax allows:
    /// extra and trailing slashes, `.` and `x/..` components inserted between components, written
    /// in any of the `Binds` and `Mounts` forms with any destination and options. The generator is
    /// a fixed-seed xorshift (no new dependency; a failing case prints its seed and the string).
    #[test]
    fn decorated_denied_sources_stay_denied() {
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }
            fn below(&mut self, n: u64) -> u64 {
                self.next() % n
            }
        }
        // (denied path, as components); every one must stay denied, and so must everything under
        let bases: &[&[&str]] = &[
            &[],
            &["etc"],
            &["etc", "ssh"],
            &["root", ".ssh"],
            &["root"],
            &["var", "lib", "docker"],
            &["var", "run", "docker.sock"],
            &["var", "run"],
            &["run"],
            &["proc"],
            &["sys"],
            &["dev"],
            &["boot"],
            &["var"],
        ];
        let junk = ["", "x/..", ".", "y/./..", "a/b/../..", "", "//"];
        let mut checked = 0u32;
        for seed in 1u64..=400 {
            let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed.wrapping_mul(0xD134_2543_DE82_EF95));
            for base in bases {
                let mut path = String::from("/");
                for _ in 0..=rng.below(3) {
                    path.push_str(junk[rng.below(junk.len() as u64) as usize]);
                    path.push_str(&"/".repeat(1 + rng.below(3) as usize));
                }
                for c in base.iter() {
                    path.push_str(c);
                    path.push_str(&"/".repeat(1 + rng.below(3) as usize));
                    if rng.below(3) == 0 {
                        // a detour that comes back
                        path.push_str(junk[1 + rng.below(junk.len() as u64 - 1) as usize]);
                        path.push('/');
                    }
                }
                // sometimes a trailing child under the denied path (not for the ancestors: a
                // child of `/var` is not itself denied)
                if rng.below(2) == 0 && !base.is_empty() && *base != ["var"] {
                    path.push_str("child/file");
                }
                let dst = ["/x", "/host", "/mnt/a b", "/x:ro", "/x:rw,z"][rng.below(5) as usize];
                let bind = format!("{path}:{dst}");
                assert!(
                    host_config_is_dangerous(&json!({ "Binds": [bind.clone()] })),
                    "seed {seed}: Binds {bind:?} was allowed"
                );
                assert!(
                    mount_refused(&path),
                    "seed {seed}: Mounts {path:?} was allowed"
                );
                // and among harmless neighbours
                assert!(
                    host_config_is_dangerous(&json!({
                        "Binds": ["/srv/a:/a", bind.clone(), "vol:/v"]
                    })),
                    "seed {seed}: {bind:?} among harmless binds"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 400 * bases.len() as u32);
    }

    /// The same generator on ALLOWED sources: decorating an ordinary path never makes it denied
    /// (the normaliser does not over-reach).
    #[test]
    fn decorated_ordinary_sources_stay_allowed() {
        for path in [
            "/srv/app//data/",
            "/srv/./app/x/..//data",
            "//srv/app",
            "/data/etc/../root-copy",
            "/opt//vezha-app/./etc/",
            "/var/log//nginx/",
            "/var/www/./html",
        ] {
            assert!(!bind_refused(path), "{path}");
            assert!(!mount_refused(path), "{path}");
        }
    }

    /// The reason is given and names the field (it is what the log shows).
    #[test]
    fn the_reason_names_what_was_refused() {
        let why = danger_v2(&json!({ "Binds": ["/etc/ssh:/x"] })).unwrap();
        assert!(why.contains("/etc"), "{why}");
        let why = danger_v2(&json!({ "CapAdd": ["SYS_MODULE"] })).unwrap();
        assert!(why.contains("SYS_MODULE"), "{why}");
        assert!(danger_v2(&json!({})).is_none());
    }
}
