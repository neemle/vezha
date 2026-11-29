//! Shared by the VEZHA-36 O4 QA test files that use the independent relay (`tests/fixtures/qa_relay.py`): the test CA, the relay process, the readers of what it stored.
#![allow(dead_code)] // each test file uses a part of it

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use vezha_adapter_smtp::SmtpSettings;
use vezha_application::{Mail, MailLimits};

pub const USER: &str = "qa-user";
pub const PASS: &str = "qa-pass-S3cret!";
pub const FROM: &str = "Vezha <noreply@vezha.test>";
pub const LIMITS: MailLimits = MailLimits {
    connect_timeout: Duration::from_secs(5),
    total_timeout: Duration::from_secs(20),
};

pub static DIRS: AtomicUsize = AtomicUsize::new(0);

pub struct Pki {
    pub ca_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
}

pub fn pki(dns: &[&str]) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "qa o4 ca");
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "qa relay");
    p.subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    for name in dns {
        p.subject_alt_names
            .push(SanType::DnsName((*name).to_string().try_into().unwrap()));
    }
    let cert = p.signed_by(&key, &ca_cert, &ca_key).unwrap();
    Pki {
        ca_der: ca_cert.der().to_vec(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

pub struct Relay {
    pub child: Child,
    pub port: u16,
    pub out: PathBuf,
    pub pki: Pki,
}

impl Relay {
    pub fn start(mode: &str, extra: &[&str]) -> Relay {
        Relay::start_with(mode, extra, &["localhost"])
    }

    pub fn start_with(mode: &str, extra: &[&str], dns: &[&str]) -> Relay {
        let out = std::env::temp_dir().join(format!(
            "qa-o4-relay-{}-{}",
            std::process::id(),
            DIRS.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&out).unwrap();
        let pki = pki(dns);
        std::fs::write(out.join("server.pem"), &pki.cert_pem).unwrap();
        std::fs::write(out.join("server.key"), &pki.key_pem).unwrap();
        let python = std::env::var("QA_PYTHON").unwrap_or_else(|_| "python3".to_string());
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/qa_relay.py");
        let mut child = Command::new(&python)
            .arg("-I")
            .arg(&script)
            .arg("--cert")
            .arg(out.join("server.pem"))
            .arg("--key")
            .arg(out.join("server.key"))
            .arg("--out")
            .arg(out.join("store"))
            .arg("--mode")
            .arg(mode)
            .args(extra)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| {
                panic!("cannot start `{python}` (this QA test needs python3 on PATH): {e}")
            });
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let port: u16 = line
            .trim()
            .strip_prefix("PORT ")
            .unwrap_or_else(|| panic!("the relay said {line:?}"))
            .parse()
            .unwrap();
        Relay {
            child,
            port,
            out: out.join("store"),
            pki,
        }
    }

    pub fn settings(&self, host: &str) -> SmtpSettings {
        SmtpSettings::new(host, self.port, USER, PASS, FROM)
            .with_extra_root_der(self.pki.ca_der.clone())
    }

    pub fn meta(&self, n: usize) -> HashMap<String, String> {
        let text = std::fs::read_to_string(self.out.join(format!("msg{n}.meta")))
            .unwrap_or_else(|e| panic!("msg{n}.meta: {e}"));
        text.lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    pub fn read(&self, n: usize, ext: &str) -> Vec<u8> {
        std::fs::read(self.out.join(format!("msg{n}.{ext}")))
            .unwrap_or_else(|e| panic!("msg{n}.{ext}: {e}"))
    }

    pub fn stored(&self) -> usize {
        std::fs::read_dir(&self.out)
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".eml"))
                    .count()
            })
            .unwrap_or(0)
    }

    /// Every line the client sent on every connection (the logs are written when a connection ends: give them a moment).
    pub fn client_lines(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(400));
        let mut all = Vec::new();
        let mut names: Vec<_> = std::fs::read_dir(&self.out)
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        for name in names
            .into_iter()
            .filter(|n| n.starts_with("conn") && n.ends_with(".log"))
        {
            all.extend(
                std::fs::read_to_string(self.out.join(name))
                    .unwrap()
                    .lines()
                    .map(str::to_string),
            );
        }
        all
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(parent) = self.out.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}

pub fn mail(to: &str, subject: &str, body: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: subject.to_string(),
        body: body.to_string(),
    }
}

pub fn lf(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}
