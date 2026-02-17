using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Extensions.Configuration;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Vezha.Domain.Interfaces;
using X509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace Vezha.Infrastructure.Certificate;

public class BouncyCastleCertificateAuthority : ICertificateAuthority
{
    private readonly AsymmetricCipherKeyPair _caKeyPair;
    private readonly X509Certificate _caCert;
    private readonly byte[] _caPem;

    public BouncyCastleCertificateAuthority(IConfiguration configuration)
    {
        var caKeyPath = configuration.GetValue<string>("CA_KEY_PATH");
        var caCertPath = configuration.GetValue<string>("CA_CERT_PATH");

        if (!string.IsNullOrEmpty(caKeyPath) && File.Exists(caKeyPath) &&
            !string.IsNullOrEmpty(caCertPath) && File.Exists(caCertPath))
        {
            using var keyReader = new StreamReader(caKeyPath);
            var pemReader = new PemReader(keyReader);
            _caKeyPair = (AsymmetricCipherKeyPair)pemReader.ReadObject();

            using var certReader = new StreamReader(caCertPath);
            var certPemReader = new PemReader(certReader);
            _caCert = (X509Certificate)certPemReader.ReadObject();
            _caPem = File.ReadAllBytes(caCertPath);
        }
        else
        {
            // Generate self-signed CA for development
            var keyGen = new RsaKeyPairGenerator();
            keyGen.Init(new Org.BouncyCastle.Crypto.KeyGenerationParameters(new SecureRandom(), 4096));
            _caKeyPair = keyGen.GenerateKeyPair();

            var certGen = new X509V3CertificateGenerator();
            var serialNumber = BigInteger.ProbablePrime(120, new Random());
            certGen.SetSerialNumber(serialNumber);
            var subject = new X509Name("CN=Vezha Internal CA, O=Vezha, C=UA");
            certGen.SetIssuerDN(subject);
            certGen.SetSubjectDN(subject);
            certGen.SetNotBefore(DateTime.UtcNow);
            certGen.SetNotAfter(DateTime.UtcNow.AddYears(10));
            certGen.SetPublicKey(_caKeyPair.Public);
            certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
            certGen.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign));

            var signatureFactory = new Asn1SignatureFactory("SHA256WITHRSA", _caKeyPair.Private);
            _caCert = certGen.Generate(signatureFactory);

            using var ms = new MemoryStream();
            using var writer = new StreamWriter(ms);
            var pemWriter = new PemWriter(writer);
            pemWriter.WriteObject(_caCert);
            writer.Flush();
            _caPem = ms.ToArray();
        }
    }

    public MintedCertificate MintClientCert(Guid serverId)
    {
        var keyGen = new RsaKeyPairGenerator();
        keyGen.Init(new Org.BouncyCastle.Crypto.KeyGenerationParameters(new SecureRandom(), 2048));
        var clientKeyPair = keyGen.GenerateKeyPair();

        var certGen = new X509V3CertificateGenerator();
        var serial = BigInteger.ProbablePrime(120, new Random());
        certGen.SetSerialNumber(serial);
        certGen.SetIssuerDN(_caCert.SubjectDN);
        certGen.SetSubjectDN(new X509Name($"CN={serverId}, O=Vezha Agent"));
        var notBefore = DateTime.UtcNow;
        var notAfter = DateTime.UtcNow.AddYears(1);
        certGen.SetNotBefore(notBefore);
        certGen.SetNotAfter(notAfter);
        certGen.SetPublicKey(clientKeyPair.Public);

        certGen.AddExtension(X509Extensions.BasicConstraints, false, new BasicConstraints(false));
        certGen.AddExtension(X509Extensions.KeyUsage, true,
            new KeyUsage(KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment));
        certGen.AddExtension(X509Extensions.ExtendedKeyUsage, false,
            new ExtendedKeyUsage(KeyPurposeID.IdKPClientAuth));

        // Add server_id as SAN (URI)
        var sanBuilder = new GeneralNames(new GeneralName(
            GeneralName.UniformResourceIdentifier, $"urn:vezha:server:{serverId}"));
        certGen.AddExtension(X509Extensions.SubjectAlternativeName, false, sanBuilder);

        var signatureFactory = new Asn1SignatureFactory("SHA256WITHRSA", _caKeyPair.Private);
        var cert = certGen.Generate(signatureFactory);

        return new MintedCertificate(
            CertPem: ToPem(cert),
            KeyPem: ToKeyPem(clientKeyPair.Private),
            CaChainPem: _caPem,
            NotBefore: notBefore,
            NotAfter: notAfter,
            Serial: serial.ToString(16)
        );
    }

    private static byte[] ToPem(X509Certificate cert)
    {
        using var ms = new MemoryStream();
        using var writer = new StreamWriter(ms);
        var pemWriter = new PemWriter(writer);
        pemWriter.WriteObject(cert);
        writer.Flush();
        return ms.ToArray();
    }

    private static byte[] ToKeyPem(AsymmetricKeyParameter key)
    {
        using var ms = new MemoryStream();
        using var writer = new StreamWriter(ms);
        var pemWriter = new PemWriter(writer);
        pemWriter.WriteObject(key);
        writer.Flush();
        return ms.ToArray();
    }
}
