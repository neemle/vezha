using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Grpc.Core;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.Domain.Entities;
using Vezha.Domain.Interfaces;
using Vezha.Enrollment.GrpcServices;
using Vezha.Proto.V1;
using Vezha.UnitTests.Helpers;
using Xunit;
using DomainEnums = Vezha.Domain.Enums;

namespace Vezha.UnitTests.Services;

public class EnrollmentGrpcServiceTests
{
    private readonly EnrollmentGrpcService _service;
    private readonly Infrastructure.Data.BusinessDbContext _db;
    private readonly Mock<ICertificateAuthority> _mockCa;

    public EnrollmentGrpcServiceTests()
    {
        _db = TestDbContextHelper.CreateInMemoryContext();
        _mockCa = new Mock<ICertificateAuthority>();
        _service = new EnrollmentGrpcService(
            _db,
            _mockCa.Object,
            Mock.Of<IAuditService>(),
            Mock.Of<ILogger<EnrollmentGrpcService>>());
    }

    private static string ComputeOtpHash(string otp)
    {
        var bytes = Encoding.UTF8.GetBytes(otp);
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private (User Owner, Cluster Cluster) SeedClusterWithOwner()
    {
        var customer = new Customer
        {
            Id = Guid.NewGuid(),
            Name = "TestCustomer",
            LicenseLevel = DomainEnums.LicenseLevel.Level360,
            CreatedAt = DateTime.UtcNow
        };
        _db.Customers.Add(customer);

        var owner = new User
        {
            Id = Guid.NewGuid(),
            Email = $"enroll-test-{Guid.NewGuid():N}@test.com",
            PasswordHash = "not-a-real-hash",
            Name = "TestOwner",
            CustomerId = customer.Id,
            CreatedAt = DateTime.UtcNow,
            UpdatedAt = DateTime.UtcNow
        };
        _db.Users.Add(owner);

        var cluster = new Cluster
        {
            Id = Guid.NewGuid(),
            OwnerId = owner.Id,
            Name = "TestCluster",
            CreatedAt = DateTime.UtcNow
        };
        _db.Clusters.Add(cluster);
        _db.SaveChanges();

        return (owner, cluster);
    }

    private EnrollmentOtp SeedJoinOtp(Guid clusterId, string otp, DateTime? expiresAt = null, DateTime? usedAt = null)
    {
        var otpEntity = new EnrollmentOtp
        {
            Id = Guid.NewGuid(),
            ClusterId = clusterId,
            OtpHash = ComputeOtpHash(otp),
            Type = DomainEnums.OtpType.Join,
            ExpiresAt = expiresAt ?? DateTime.UtcNow.AddHours(1),
            UsedAt = usedAt
        };
        _db.EnrollmentOtps.Add(otpEntity);
        _db.SaveChanges();
        return otpEntity;
    }

    [Fact]
    public async Task JoinWithOtp_ValidOtp_CreatesServerAndReturnsResponse()
    {
        var (_, cluster) = SeedClusterWithOwner();
        var otp = "test-otp-123";
        SeedJoinOtp(cluster.Id, otp);

        var request = new JoinWithOtpRequest
        {
            Otp = otp,
            ClusterId = cluster.Id.ToString(),
            Hostname = "test-host",
            Os = "Linux",
            OsVersion = "5.15",
            Arch = "x86_64"
        };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var response = await _service.JoinWithOtp(request, ctx);

        Assert.NotEmpty(response.ServerId);
        Assert.NotEmpty(response.BootstrapToken);
        Assert.Equal("TestCluster", response.ClusterName);

        // Verify server was created in DB
        var serverId = Guid.Parse(response.ServerId);
        var server = await _db.Servers.FindAsync(serverId);
        Assert.NotNull(server);
        Assert.Equal("test-host", server.Hostname);
        Assert.Equal(cluster.Id, server.ClusterId);
    }

    [Fact]
    public async Task JoinWithOtp_CreatesFreeLicense()
    {
        var (owner, cluster) = SeedClusterWithOwner();
        var otp = "free-license-otp";
        SeedJoinOtp(cluster.Id, otp);

        var request = new JoinWithOtpRequest
        {
            Otp = otp,
            ClusterId = cluster.Id.ToString(),
            Hostname = "free-lic-host",
            Os = "Linux",
            OsVersion = "6.1",
            Arch = "x86_64"
        };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var response = await _service.JoinWithOtp(request, ctx);

        var serverId = Guid.Parse(response.ServerId);

        // Verify license was created
        var license = _db.Licenses.FirstOrDefault(
            l => l.CreatedByUserId == owner.Id);
        Assert.NotNull(license);
        Assert.Equal(DomainEnums.LicenseLevel.Total, license.Level);
        Assert.Equal(1, license.DurationMonths);

        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        Assert.Equal(today, license.StartDate);
        Assert.Equal(today.AddDays(30), license.EndDate);

        // Verify assignment was created
        var assignment = _db.ServerLicenseAssignments.FirstOrDefault(
            a => a.ServerId == serverId);
        Assert.NotNull(assignment);
        Assert.Equal(license.Id, assignment.LicenseId);
        Assert.False(assignment.IsPending);
        Assert.Equal(today, assignment.ActivatesAt);
    }

    [Fact]
    public async Task JoinWithOtp_InvalidOtp_ThrowsNotFound()
    {
        var (_, cluster) = SeedClusterWithOwner();
        SeedJoinOtp(cluster.Id, "correct-otp");

        var request = new JoinWithOtpRequest
        {
            Otp = "wrong-otp",
            ClusterId = cluster.Id.ToString(),
            Hostname = "test-host",
            Os = "Linux",
            OsVersion = "5.15",
            Arch = "x86_64"
        };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var ex = await Assert.ThrowsAsync<RpcException>(() => _service.JoinWithOtp(request, ctx));
        Assert.Equal(StatusCode.NotFound, ex.StatusCode);
    }

    [Fact]
    public async Task JoinWithOtp_ExpiredOtp_ThrowsNotFound()
    {
        var (_, cluster) = SeedClusterWithOwner();
        SeedJoinOtp(cluster.Id, "expired-otp", expiresAt: DateTime.UtcNow.AddHours(-1));

        var request = new JoinWithOtpRequest
        {
            Otp = "expired-otp",
            ClusterId = cluster.Id.ToString(),
            Hostname = "test-host",
            Os = "Linux",
            OsVersion = "5.15",
            Arch = "x86_64"
        };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var ex = await Assert.ThrowsAsync<RpcException>(() => _service.JoinWithOtp(request, ctx));
        Assert.Equal(StatusCode.NotFound, ex.StatusCode);
    }

    [Fact]
    public async Task JoinWithOtp_UsedOtp_ThrowsNotFound()
    {
        var (_, cluster) = SeedClusterWithOwner();
        SeedJoinOtp(cluster.Id, "used-otp", usedAt: DateTime.UtcNow.AddMinutes(-5));

        var request = new JoinWithOtpRequest
        {
            Otp = "used-otp",
            ClusterId = cluster.Id.ToString(),
            Hostname = "test-host",
            Os = "Linux",
            OsVersion = "5.15",
            Arch = "x86_64"
        };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var ex = await Assert.ThrowsAsync<RpcException>(() => _service.JoinWithOtp(request, ctx));
        Assert.Equal(StatusCode.NotFound, ex.StatusCode);
    }

    [Fact]
    public async Task JoinWithOtp_WrongCluster_ThrowsNotFound()
    {
        var (_, cluster) = SeedClusterWithOwner();
        SeedJoinOtp(cluster.Id, "my-otp");

        var wrongClusterId = Guid.NewGuid();
        var request = new JoinWithOtpRequest
        {
            Otp = "my-otp",
            ClusterId = wrongClusterId.ToString(),
            Hostname = "test-host",
            Os = "Linux",
            OsVersion = "5.15",
            Arch = "x86_64"
        };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var ex = await Assert.ThrowsAsync<RpcException>(() => _service.JoinWithOtp(request, ctx));
        Assert.Equal(StatusCode.NotFound, ex.StatusCode);
    }

    [Fact]
    public async Task ReconnectWithOtp_ValidOtp_ReturnsBootstrapToken()
    {
        var (_, cluster) = SeedClusterWithOwner();
        var serverId = Guid.NewGuid();
        _db.Servers.Add(new Vezha.Domain.Entities.Server
        {
            Id = serverId,
            ClusterId = cluster.Id,
            Name = "test-server",
            Hostname = "test-host",
            Os = "Linux",
            CreatedAt = DateTime.UtcNow
        });

        var reconnectOtp = "reconnect-otp-456";
        _db.EnrollmentOtps.Add(new EnrollmentOtp
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            ServerId = serverId,
            OtpHash = ComputeOtpHash(reconnectOtp),
            Type = DomainEnums.OtpType.Reconnect,
            ExpiresAt = DateTime.UtcNow.AddHours(1)
        });
        _db.SaveChanges();

        var request = new ReconnectWithOtpRequest
        {
            ServerId = serverId.ToString(),
            ReconnectOtp = reconnectOtp
        };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var response = await _service.ReconnectWithOtp(request, ctx);

        Assert.NotEmpty(response.BootstrapToken);
        Assert.Contains(serverId.ToString(), response.BootstrapToken);
    }

    [Fact]
    public async Task ReconnectWithOtp_InvalidOtp_ThrowsNotFound()
    {
        var (_, cluster) = SeedClusterWithOwner();
        var serverId = Guid.NewGuid();
        _db.Servers.Add(new Vezha.Domain.Entities.Server
        {
            Id = serverId,
            ClusterId = cluster.Id,
            Name = "test-server",
            Hostname = "test-host",
            Os = "Linux",
            CreatedAt = DateTime.UtcNow
        });
        _db.EnrollmentOtps.Add(new EnrollmentOtp
        {
            Id = Guid.NewGuid(),
            ClusterId = cluster.Id,
            ServerId = serverId,
            OtpHash = ComputeOtpHash("real-otp"),
            Type = DomainEnums.OtpType.Reconnect,
            ExpiresAt = DateTime.UtcNow.AddHours(1)
        });
        _db.SaveChanges();

        var request = new ReconnectWithOtpRequest
        {
            ServerId = serverId.ToString(),
            ReconnectOtp = "wrong-otp"
        };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var ex = await Assert.ThrowsAsync<RpcException>(() => _service.ReconnectWithOtp(request, ctx));
        Assert.Equal(StatusCode.NotFound, ex.StatusCode);
    }

    [Fact]
    public async Task MintCert_ValidToken_ReturnsCertificate()
    {
        var (_, cluster) = SeedClusterWithOwner();
        var serverId = Guid.NewGuid();
        _db.Servers.Add(new Vezha.Domain.Entities.Server
        {
            Id = serverId,
            ClusterId = cluster.Id,
            Name = "test-server",
            Hostname = "test-host",
            Os = "Linux",
            CreatedAt = DateTime.UtcNow
        });
        _db.SaveChanges();

        var minted = new MintedCertificate(
            CertPem: Encoding.UTF8.GetBytes("CERT-PEM"),
            KeyPem: Encoding.UTF8.GetBytes("KEY-PEM"),
            CaChainPem: Encoding.UTF8.GetBytes("CA-CHAIN"),
            NotBefore: DateTime.UtcNow,
            NotAfter: DateTime.UtcNow.AddYears(1),
            Serial: "SERIAL-123"
        );
        _mockCa.Setup(ca => ca.MintClientCert(serverId)).Returns(minted);

        // Build a valid bootstrap token: serverId:randomHex
        var bootstrapToken = $"{serverId}:{Convert.ToHexString(RandomNumberGenerator.GetBytes(32))}";
        var request = new MintCertRequest { BootstrapToken = bootstrapToken };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var response = await _service.MintCert(request, ctx);

        Assert.Equal("SERIAL-123", response.Serial);
        Assert.Equal(Encoding.UTF8.GetBytes("CERT-PEM"), response.ClientCertPem.ToByteArray());
        Assert.Equal(Encoding.UTF8.GetBytes("KEY-PEM"), response.ClientKeyPem.ToByteArray());

        // Verify cert stored in DB
        var cert = _db.ServerCertificates.FirstOrDefault(c => c.ServerId == serverId);
        Assert.NotNull(cert);
        Assert.Equal("SERIAL-123", cert.Serial);
    }

    [Fact]
    public async Task MintCert_InvalidToken_ThrowsUnauthenticated()
    {
        var request = new MintCertRequest { BootstrapToken = "not-a-valid-token" };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var ex = await Assert.ThrowsAsync<RpcException>(() => _service.MintCert(request, ctx));
        Assert.Equal(StatusCode.Unauthenticated, ex.StatusCode);
    }

    [Fact]
    public async Task MintCert_ServerNotFound_ThrowsNotFound()
    {
        var nonExistentServerId = Guid.NewGuid();
        var bootstrapToken = $"{nonExistentServerId}:{Convert.ToHexString(RandomNumberGenerator.GetBytes(32))}";
        var request = new MintCertRequest { BootstrapToken = bootstrapToken };

        var ctx = GrpcTestHelpers.CreateMockServerCallContext();
        var ex = await Assert.ThrowsAsync<RpcException>(() => _service.MintCert(request, ctx));
        Assert.Equal(StatusCode.NotFound, ex.StatusCode);
    }

    [Fact]
    public void HashOtp_ProducesConsistentHash()
    {
        var method = typeof(EnrollmentGrpcService).GetMethod("HashOtp",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);

        var hash1 = (string)method.Invoke(null, new object[] { "test-otp" })!;
        var hash2 = (string)method.Invoke(null, new object[] { "test-otp" })!;

        Assert.Equal(hash1, hash2);
        Assert.Equal(64, hash1.Length); // SHA256 hex = 64 chars
        Assert.True(hash1.All(c => "0123456789abcdef".Contains(c)));

        // Verify against known computation
        var expected = ComputeOtpHash("test-otp");
        Assert.Equal(expected, hash1);
    }

    [Fact]
    public void GenerateBootstrapToken_ContainsServerId()
    {
        var method = typeof(EnrollmentGrpcService).GetMethod("GenerateBootstrapToken",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);

        var serverId = Guid.NewGuid();
        var token = (string)method.Invoke(null, new object[] { serverId })!;

        Assert.StartsWith(serverId.ToString(), token);
        Assert.Contains(":", token);
        var parts = token.Split(':');
        Assert.Equal(2, parts.Length);
        Assert.Equal(serverId.ToString(), parts[0]);
        Assert.Equal(64, parts[1].Length); // 32 bytes hex = 64 chars
    }

    [Fact]
    public void ValidateBootstrapToken_ValidToken_ReturnsGuid()
    {
        var method = typeof(EnrollmentGrpcService).GetMethod("ValidateBootstrapToken",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);

        var serverId = Guid.NewGuid();
        var token = $"{serverId}:abcdef1234567890";
        var result = (Guid?)method.Invoke(null, new object[] { token });

        Assert.NotNull(result);
        Assert.Equal(serverId, result.Value);
    }

    [Fact]
    public void ValidateBootstrapToken_InvalidToken_ReturnsNull()
    {
        var method = typeof(EnrollmentGrpcService).GetMethod("ValidateBootstrapToken",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);

        var result1 = (Guid?)method.Invoke(null, new object[] { "no-colon-here" });
        Assert.Null(result1);

        var result2 = (Guid?)method.Invoke(null, new object[] { "not-a-guid:abcdef" });
        Assert.Null(result2);

        var result3 = (Guid?)method.Invoke(null, new object[] { "" });
        Assert.Null(result3);
    }
}
