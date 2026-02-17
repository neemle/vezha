using System.Security.Cryptography;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Microsoft.EntityFrameworkCore;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Proto.V1;

namespace Vezha.Enrollment.GrpcServices;

public class EnrollmentGrpcService : Proto.V1.Enrollment.EnrollmentBase
{
    private readonly IBusinessDbContext _db;
    private readonly ICertificateAuthority _ca;
    private readonly ILogger<EnrollmentGrpcService> _logger;

    public EnrollmentGrpcService(IBusinessDbContext db, ICertificateAuthority ca, ILogger<EnrollmentGrpcService> logger)
    {
        _db = db;
        _ca = ca;
        _logger = logger;
    }

    public override async Task<JoinWithOtpResponse> JoinWithOtp(JoinWithOtpRequest request, ServerCallContext context)
    {
        var otpHash = HashOtp(request.Otp);
        var otp = await _db.EnrollmentOtps
            .Include(o => o.Cluster)
            .FirstOrDefaultAsync(o =>
                o.ClusterId == Guid.Parse(request.ClusterId) &&
                o.Type == OtpType.Join &&
                o.OtpHash == otpHash &&
                o.UsedAt == null &&
                o.ExpiresAt > DateTime.UtcNow,
                context.CancellationToken);

        if (otp is null)
            throw new RpcException(new Status(StatusCode.NotFound, "Invalid or expired OTP"));

        var serverId = Guid.NewGuid();
        var server = new Server
        {
            Id = serverId,
            ClusterId = otp.ClusterId,
            Name = request.Hostname,
            Hostname = request.Hostname,
            Os = $"{request.Os} {request.OsVersion} {request.Arch}",
            CreatedAt = DateTime.UtcNow
        };

        _db.Servers.Add(server);
        otp.UsedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync(context.CancellationToken);

        var bootstrapToken = GenerateBootstrapToken(serverId);

        return new JoinWithOtpResponse
        {
            ServerId = serverId.ToString(),
            BootstrapToken = bootstrapToken,
            ClusterName = otp.Cluster.Name
        };
    }

    public override async Task<ReconnectWithOtpResponse> ReconnectWithOtp(ReconnectWithOtpRequest request, ServerCallContext context)
    {
        var serverId = Guid.Parse(request.ServerId);
        var otpHash = HashOtp(request.ReconnectOtp);

        var otp = await _db.EnrollmentOtps
            .FirstOrDefaultAsync(o =>
                o.ServerId == serverId &&
                o.Type == OtpType.Reconnect &&
                o.OtpHash == otpHash &&
                o.UsedAt == null &&
                o.ExpiresAt > DateTime.UtcNow,
                context.CancellationToken);

        if (otp is null)
            throw new RpcException(new Status(StatusCode.NotFound, "Invalid or expired OTP"));

        otp.UsedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync(context.CancellationToken);

        var bootstrapToken = GenerateBootstrapToken(serverId);

        return new ReconnectWithOtpResponse
        {
            BootstrapToken = bootstrapToken
        };
    }

    public override async Task<MintCertResponse> MintCert(MintCertRequest request, ServerCallContext context)
    {
        var serverId = ValidateBootstrapToken(request.BootstrapToken);
        if (serverId is null)
            throw new RpcException(new Status(StatusCode.Unauthenticated, "Invalid bootstrap token"));

        var server = await _db.Servers.FindAsync(new object[] { serverId.Value }, context.CancellationToken);
        if (server is null)
            throw new RpcException(new Status(StatusCode.NotFound, "Server not found"));

        var minted = _ca.MintClientCert(serverId.Value);

        var cert = new ServerCertificate
        {
            Id = Guid.NewGuid(),
            ServerId = serverId.Value,
            Serial = minted.Serial,
            NotBefore = minted.NotBefore,
            NotAfter = minted.NotAfter
        };

        _db.ServerCertificates.Add(cert);
        await _db.SaveChangesAsync(context.CancellationToken);

        return new MintCertResponse
        {
            ClientCertPem = ByteString.CopyFrom(minted.CertPem),
            ClientKeyPem = ByteString.CopyFrom(minted.KeyPem),
            CaChainPem = ByteString.CopyFrom(minted.CaChainPem),
            NotBefore = Timestamp.FromDateTime(DateTime.SpecifyKind(minted.NotBefore, DateTimeKind.Utc)),
            NotAfter = Timestamp.FromDateTime(DateTime.SpecifyKind(minted.NotAfter, DateTimeKind.Utc)),
            Serial = minted.Serial
        };
    }

    private static string HashOtp(string otp)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(otp);
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string GenerateBootstrapToken(Guid serverId)
    {
        var random = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        return $"{serverId}:{random}";
    }

    private static Guid? ValidateBootstrapToken(string token)
    {
        var parts = token.Split(':');
        if (parts.Length != 2) return null;
        if (!Guid.TryParse(parts[0], out var serverId)) return null;
        return serverId;
    }
}
