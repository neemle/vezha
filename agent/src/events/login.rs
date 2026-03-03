use crate::grpc::proto::UserSessionEvent;

#[cfg(target_os = "linux")]
pub fn detect_login_events() -> Vec<UserSessionEvent> {
    use std::sync::Mutex;
    use std::collections::HashSet;
    static KNOWN_SESSIONS: Mutex<Option<HashSet<String>>> = Mutex::new(None);

    let current = read_utmp_sessions();
    let mut guard = KNOWN_SESSIONS.lock().unwrap();
    let events = match guard.as_ref() {
        Some(prev) => {
            let mut evts = Vec::new();
            for sess in &current {
                if !prev.contains(sess) {
                    let parts: Vec<&str> = sess.splitn(3, '|').collect();
                    evts.push(UserSessionEvent {
                        event_type: crate::grpc::proto::UserSessionEventType::LoginSuccess.into(),
                        username: parts.first().unwrap_or(&"").to_string(),
                        method: parts.get(1).unwrap_or(&"console").to_string(),
                        source_ip: String::new(),
                        logon_id: parts.get(2).unwrap_or(&"").to_string(),
                        ..Default::default()
                    });
                }
            }
            for sess in prev {
                if !current.contains(sess) {
                    let parts: Vec<&str> = sess.splitn(3, '|').collect();
                    evts.push(UserSessionEvent {
                        event_type: crate::grpc::proto::UserSessionEventType::Logout.into(),
                        username: parts.first().unwrap_or(&"").to_string(),
                        method: parts.get(1).unwrap_or(&"console").to_string(),
                        source_ip: String::new(),
                        logon_id: parts.get(2).unwrap_or(&"").to_string(),
                        ..Default::default()
                    });
                }
            }
            evts
        }
        None => Vec::new(),
    };
    *guard = Some(current);
    events
}

#[cfg(target_os = "linux")]
fn read_utmp_sessions() -> std::collections::HashSet<String> {
    use std::collections::HashSet;
    use std::io::Read;

    let mut sessions = HashSet::new();
    let Ok(mut file) = std::fs::File::open("/var/run/utmp") else {
        return sessions;
    };
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return sessions;
    }
    // utmp entry size is 384 bytes on x86_64 Linux
    let entry_size = 384;
    for chunk in buf.chunks_exact(entry_size) {
        let ut_type = i32::from_ne_bytes(
            chunk[0..4].try_into().unwrap_or([0; 4]),
        );
        if ut_type != 7 {
            continue; // USER_PROCESS = 7
        }
        let user = std::str::from_utf8(&chunk[4..36])
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_string();
        let line = std::str::from_utf8(&chunk[40..72])
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_string();
        let id = std::str::from_utf8(&chunk[36..40])
            .unwrap_or("")
            .trim_end_matches('\0')
            .to_string();
        if !user.is_empty() {
            sessions.insert(format!("{}|{}|{}", user, line, id));
        }
    }
    sessions
}

#[cfg(target_os = "macos")]
pub fn detect_login_events() -> Vec<UserSessionEvent> {
    tracing::debug!("detect_login_events called on macOS (stub)");
    Vec::new()
}

#[cfg(target_os = "windows")]
pub fn detect_login_events() -> Vec<UserSessionEvent> {
    tracing::debug!("detect_login_events called on Windows (stub)");
    Vec::new()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn detect_login_events() -> Vec<UserSessionEvent> {
    tracing::debug!("detect_login_events called on unsupported platform (stub)");
    Vec::new()
}
