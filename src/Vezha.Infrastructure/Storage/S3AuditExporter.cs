using Amazon.S3;
using Amazon.S3.Model;
using Microsoft.Extensions.Configuration;
using Vezha.Domain.Interfaces;

namespace Vezha.Infrastructure.Storage;

public class S3AuditExporter : IAuditExportStorage
{
    private readonly IAmazonS3 _s3Client;
    private readonly string _bucketName;

    public S3AuditExporter(IAmazonS3 s3Client, IConfiguration configuration)
    {
        _s3Client = s3Client;
        _bucketName = configuration.GetValue("S3_AUDIT_BUCKET", "vezha-audit")!;
    }

    public async Task UploadAsync(string objectKey, Stream zipStream, CancellationToken ct = default)
    {
        var request = new PutObjectRequest
        {
            BucketName = _bucketName,
            Key = objectKey,
            InputStream = zipStream,
            ContentType = "application/zip"
        };

        await _s3Client.PutObjectAsync(request, ct);
    }
}
