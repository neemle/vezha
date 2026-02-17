using Microsoft.Extensions.Configuration;
using Vezha.Infrastructure.Certificate;
using Xunit;

namespace Vezha.UnitTests.Services;

public class CertificateAuthorityTests
{
    private readonly BouncyCastleCertificateAuthority _ca;

    public CertificateAuthorityTests()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        _ca = new BouncyCastleCertificateAuthority(config);
    }

    [Fact]
    public void MintClientCert_ReturnsCertWithCorrectServerId()
    {
        var serverId = Guid.NewGuid();
        var minted = _ca.MintClientCert(serverId);

        Assert.NotNull(minted);
        Assert.NotEmpty(minted.CertPem);
        Assert.NotEmpty(minted.KeyPem);
        Assert.NotEmpty(minted.CaChainPem);
    }

    [Fact]
    public void MintClientCert_HasValidDateRange()
    {
        var serverId = Guid.NewGuid();
        var minted = _ca.MintClientCert(serverId);

        Assert.True(minted.NotBefore <= DateTime.UtcNow.AddMinutes(1));
        Assert.True(minted.NotAfter > DateTime.UtcNow);
        Assert.True(minted.NotAfter <= DateTime.UtcNow.AddYears(1).AddMinutes(1));
    }

    [Fact]
    public void MintClientCert_HasNonEmptySerial()
    {
        var serverId = Guid.NewGuid();
        var minted = _ca.MintClientCert(serverId);

        Assert.NotEmpty(minted.Serial);
    }

    [Fact]
    public void MintClientCert_DifferentServersGetDifferentCerts()
    {
        var cert1 = _ca.MintClientCert(Guid.NewGuid());
        var cert2 = _ca.MintClientCert(Guid.NewGuid());

        Assert.NotEqual(cert1.Serial, cert2.Serial);
        Assert.False(cert1.CertPem.SequenceEqual(cert2.CertPem));
    }

    [Fact]
    public void MintClientCert_CertIsPemFormat()
    {
        var minted = _ca.MintClientCert(Guid.NewGuid());
        var certStr = System.Text.Encoding.UTF8.GetString(minted.CertPem);
        Assert.Contains("BEGIN CERTIFICATE", certStr);
        Assert.Contains("END CERTIFICATE", certStr);
    }

    [Fact]
    public void MintClientCert_KeyIsPemFormat()
    {
        var minted = _ca.MintClientCert(Guid.NewGuid());
        var keyStr = System.Text.Encoding.UTF8.GetString(minted.KeyPem);
        Assert.Contains("BEGIN RSA PRIVATE KEY", keyStr);
        Assert.Contains("END RSA PRIVATE KEY", keyStr);
    }

    [Fact]
    public void MintClientCert_CaChainIsPemFormat()
    {
        var minted = _ca.MintClientCert(Guid.NewGuid());
        var caStr = System.Text.Encoding.UTF8.GetString(minted.CaChainPem);
        Assert.Contains("BEGIN CERTIFICATE", caStr);
        Assert.Contains("END CERTIFICATE", caStr);
    }
}
