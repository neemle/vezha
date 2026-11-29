//! A throw-away test CA and server certificates (rcgen, ring), for the STARTTLS side of the recording server.

use std::net::IpAddr;
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A CA and what it signs.
pub struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Ca {
    pub fn new(name: &str) -> Ca {
        let key = KeyPair::generate().expect("a CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, name);
        let cert = params.self_signed(&key).expect("a self-signed CA");
        Ca { cert, key }
    }

    /// The CA certificate as DER: what a client trusts as an extra root.
    pub fn der(&self) -> Vec<u8> {
        self.cert.der().to_vec()
    }

    /// A server configuration with a certificate for the IP address `ip` (and the DNS name `dns`, when given) signed by this CA.
    pub fn server_config(&self, ip: Option<IpAddr>, dns: Option<&str>) -> Arc<ServerConfig> {
        self.server_config_valid(ip, dns, None)
    }

    /// As [`Ca::server_config`], valid only between the two years given (`Some((2019, 2020))`: expired).
    pub fn server_config_valid(
        &self,
        ip: Option<IpAddr>,
        dns: Option<&str>,
        years: Option<(i32, i32)>,
    ) -> Arc<ServerConfig> {
        let key = KeyPair::generate().expect("a server key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("server params");
        if let Some((from, to)) = years {
            params.not_before = rcgen::date_time_ymd(from, 1, 1);
            params.not_after = rcgen::date_time_ymd(to, 1, 1);
        }
        params
            .distinguished_name
            .push(DnType::CommonName, "recording smtp server");
        if let Some(ip) = ip {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        }
        if let Some(dns) = dns {
            params.subject_alt_names.push(SanType::DnsName(
                dns.to_string().try_into().expect("a DNS name"),
            ));
        }
        let cert = params
            .signed_by(&key, &self.cert, &self.key)
            .expect("a server certificate");
        let chain = vec![CertificateDer::from(cert.der().to_vec())];
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, private)
            .expect("a server config");
        Arc::new(config)
    }
}
