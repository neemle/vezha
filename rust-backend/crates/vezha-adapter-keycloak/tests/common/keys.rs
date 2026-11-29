//! TEST ONLY: two fixed 2048-bit RSA key pairs (PKCS#8 PEM plus the JWK `n` / `e`), copied from the backend's `oidc_stub.rs`
//! (`PRIMARY` and `ROGUE`). They protect nothing, were never used anywhere else and must not be reused: a fixed pair avoids a slow
//! debug-build key generation and a dependency on an RSA crate. `PRIMARY` is what a fake provider publishes, `ROGUE` is a key that
//! is not.

#![allow(dead_code)]

pub struct TestKey {
    pub private_pem: &'static str,
    /// Base64url modulus, no padding (JWK `n`).
    pub n: &'static str,
    /// Base64url public exponent (JWK `e`).
    pub e: &'static str,
}


/// TEST ONLY - the key the stub publishes in its JWKS.
pub const PRIMARY: TestKey = TestKey {
    private_pem: "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3EkJwlsWtt+/o
m1Qub1k2YD0c5Mql0qcgTbuc3ie9LMzjVo0RxLCsF68GiKtfjx1Av3zW8gEc/0jO
OBXCb2VgZhCDBgkhgLynAnCjUZ4QhILBeMjoLJG+hbxjOYjbG7aUqVzGTCdCXDnq
lWA9cHICqBdJeqaumQV56mY+NE0/W7wrMoyLHyASMqcvX+lxuJxrAXSk8AZK33d+
KZllQpNPCWpbPohYLU+929EwGhJsbQytWeRgxEGZoq7dHGBf1CCQzPQHg3DNZeZp
qhAolCW20xYKzZJQYL6bjb/pOGElLeAa2NQcNIvhIaPjlW9zvc18d93dT8jjaHkm
KkNA7E89AgMBAAECggEAEvHiyj/wCQAl5Y5dcci4FLZ03I6YofxgqykgJyWeOydt
tID6bEJMfiKdTDHMekEXJ+IpCx1UHCoW4LBRICPi+8zUHJr9SuhFnYrVGTGTB+aO
mXLkZ5JlKrAwRJxpmzMM++li3mp3DZj5rVrz8Ke4RKocbtAwe5T+ShWFqx5CeDHb
N28/7akb8ZE9VqKytoTleClanxVqaULSrjccZkbF/tYm6y3HHIBpSB3DrXZuvYhS
QNTSiE0xWqGWDuK7FmQGiwmOw69Hgi5Sc2x8p1oVVlwpIYkQuFeA75XwLbQwPLTp
EnmHz4X29K9EdcYH+F/kMf/WzYySE0SRGzoi2ymswQKBgQDiUq2kV8rsh701YesI
/vQpLHIEIhfBqnv4ayz7/8BSRoR5mY6O1Zd6+MNk//bCWjVNNs+SymIftgyvRkY0
GOIdJ2n1etei7a1OAixMWe3jgUsuaFST/ZYlSDXbDDQUPZqSuyvdzA6oikQQk8l7
TqFCQ9cnVAaQWA35313i64Xj1QKBgQDPE7BXERdK6x8yPcpI9iRAn51NAy7g8u61
nfqg98WVmepDOKO70iyGdnd6LwBZ9lIHI4gnRLWQ8n+M+Lj1Mx+6N8iKizwt2NuG
ckBipxATPDF7w+i3AQXjkgu6wFCz2DTxcf93XjLHiHTlyYzGYVxj5JoKDkEoPmaj
OC5dQ8o5yQKBgCyyZWayi/oAqMZ1KyTgrTnAdFgKn6R41fjuubie/s2A7cLSJ8xf
tIXtwTEeOA6UIDi6nW4BGDXpD0JCX7UEQQu+7/cyJoof5H0mgrclf4zRyRZGNoXv
rAp641/6XgKtU+ysmHI6TZ7Nh7m6Zi07Dy/2E/TJbG5vZXs2uOUK3KttAoGBAKLe
n4G7hZB9YaoIg4PjZRwW7ofWCxcOu8XJHYlhl9xUlLaOY+mkIzUXFF3bffFEFbxb
rAkGt6/rq3rbXc4tibTTjz24yXpd6DvUvONa9v/KBjmMGwtlGJanFeaqwE7TrMCC
oyXlxxa9MwRRBBI8HYjMEoP6NjFK8ztJQt5EJVhRAoGAML81GBEVl2Wdyv/EpXEZ
vu11ox87oyAfKf6Y0AF9They1vrAAQLtMR4x2vqo1EAE8WTJvOBvV5a05AtyeBTU
XpX8NniPRo9TNPMJVqDPhbqsMFYUqNrRl0DnvCMzf/NfyzAMdO6nBrOcn6JxyH4i
tIh0A8vyqnbgAgT8QxVqTXg=
-----END PRIVATE KEY-----
",
    n: "txJCcJbFrbfv6JtULm9ZNmA9HOTKpdKnIE27nN4nvSzM41aNEcSwrBevBoirX48dQL981vIBHP9IzjgVwm9lYGYQgwYJIYC8pwJwo1GeEISCwXjI6CyRvoW8YzmI2xu2lKlcxkwnQlw56pVgPXByAqgXSXqmrpkFeepmPjRNP1u8KzKMix8gEjKnL1_pcbicawF0pPAGSt93fimZZUKTTwlqWz6IWC1PvdvRMBoSbG0MrVnkYMRBmaKu3RxgX9QgkMz0B4NwzWXmaaoQKJQlttMWCs2SUGC-m42_6ThhJS3gGtjUHDSL4SGj45Vvc73NfHfd3U_I42h5JipDQOxPPQ",
    e: "AQAB",
};

/// TEST ONLY - a second key that is never published unless a test says so.
pub const ROGUE: TestKey = TestKey {
    private_pem: "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCsK+1Rz4zpbbw7
FhtQp5rL+Vp+gp7PJ/G1DxLN84rEdJWiaCFG4A0ErOqOoPYEyCNGHGKv6uIuqqHB
qvHLQcJX5iKrbjrPEFm4V2moYOCtxIhfOkSoPaYE+Kt6VkdqKiRHLpruA3CTraZT
qHRRsvWXa0VS5C9vUVaZZWONoerfcGoaCCn9YWIQEX9Mp+8FfJROfLy8/PhxU1ow
NEwRpyvJsHAotKQEmCqvpXPhqNyjQO7PqM0xBO576ibD6mD+Omm8IiakJZYvs32I
12f+LREmhI16PC41JsXkR6lBISQ/ocZ1YCV3BFmJWU6SoHmtC8hgPAove0jXWB+M
PJCwiFLHAgMBAAECggEAPZ1MxUnW/lSgl66eINuSSKvYaEzbg3wigm6+BolBIHQu
dpv4SLJ2xjURjfBpiqWLBhSzdoxC3HuA/ttrw5cpcyZvQtVkY2TRDujtbW4aCeW6
/gVOu7ywNLg/Ob01uncRW44AsOv3NkpfKzIuSmyWelVPzk3N8fL0YFoJ6g5HjSVJ
W4v71clL6MbC+GO5dB4nFQYtJNPk+CkjeKjJUwZyEkYqKnYGp94lJce3a6PTbQCt
PaZBhC1W7xK/daXnKaQRXvBw3T7qaYBjoqXvrjY+cghM46AX2xazjCl+2qQzbNly
kvWOt990BERbZpREXpEVCOmn/LjaFGZLkqOkEmK2KQKBgQDltRlagUSdAoEfedpv
8WbejmO8cxU0PJoJbOTzPae0WuN1blJ6RCi4Z97P0iPb+sU5rhM712zOky44yyhD
Ta8wlnTkLSNjO5UoSnhSBRmNohTHTr/KunFSNZGbOVoyCij4ENd4mIYkzBRZW7UC
vQQA4qjNspdA6XsWniYcOTw8SQKBgQC/4OjbhtzIWTy+pGv+FCYtyHeA04NWdrod
xlM/1Zat7hou8fCWyPIn69l3qLpv8jKxaTcjcKB9bRnWmRDqPB07AK/rbMcpkUGP
cth1naxMOSmg2f+gvS6Mm92VhmBsmyjQnW73zuuqPT2gYHB+jYQBFEpURf/4ezuy
iAcy2VF2jwKBgQCkfzAM1A2isqxtMgHvsFwOfMGHrpI8ujlFDqpWVozGZ2AENGD0
FeNjS18QTFhJrCeYysQTUo4k0NmE6leG+xa+IMDMtlZlNcH2/H11nxlRiASBRi+q
qiGE0b/X/RZOR2BXZRgo0HEf4NWhuD7EGz/GsopX49DVN15iMBbylzo/oQKBgQC6
nghb2mLJCOGnmUrfJsGrLZns1cqbQYXqh4VYRGf0aetVVUHlpTK/2Qb89kG9txXO
rsJN2bB9zKqgqOZmqmjTheuTUYyyxO+6kLwuSFfXGpF+PAf/UYAAiWeNkdAeURn1
K+lNYxaZ0E4ruSAwNXr5gb55EEvQZCq/jMVTk0FDyQKBgBzVtAHp8+MrxIXJ3N+1
g2Wielpz0iX0iOfW5aF6eWfP8lyR6LYKsljHBsrg4OvfqRezPslUsT/7K0rYgwwZ
Bqc6vGvwYzY/jx/hMDoV2SuyfkI1BquSqFSnZfTxwBIZUF6YTdtYwYma7BPQsWvb
Ftpb0uQO8CVTxL13M5iSN+4q
-----END PRIVATE KEY-----
",
    n: "rCvtUc-M6W28OxYbUKeay_lafoKezyfxtQ8SzfOKxHSVomghRuANBKzqjqD2BMgjRhxir-riLqqhwarxy0HCV-Yiq246zxBZuFdpqGDgrcSIXzpEqD2mBPirelZHaiokRy6a7gNwk62mU6h0UbL1l2tFUuQvb1FWmWVjjaHq33BqGggp_WFiEBF_TKfvBXyUTny8vPz4cVNaMDRMEacrybBwKLSkBJgqr6Vz4ajco0Duz6jNMQTue-omw-pg_jppvCImpCWWL7N9iNdn_i0RJoSNejwuNSbF5EepQSEkP6HGdWAldwRZiVlOkqB5rQvIYDwKL3tI11gfjDyQsIhSxw",
    e: "AQAB",
};
