namespace Vezha.Domain.Interfaces;

public record MintedCertificate(
    byte[] CertPem,
    byte[] KeyPem,
    byte[] CaChainPem,
    DateTime NotBefore,
    DateTime NotAfter,
    string Serial
);

public interface ICertificateAuthority
{
    MintedCertificate MintClientCert(Guid serverId);
}
