using Amazon.S3;
using Amazon.S3.Model;
using Microsoft.Extensions.Configuration;
using Moq;
using Vezha.Infrastructure.Storage;
using Xunit;

namespace Vezha.UnitTests.Services;

public class S3AuditExporterTests
{
    [Fact]
    public async Task Upload_CallsS3PutObject()
    {
        var mockS3 = new Mock<IAmazonS3>();
        mockS3
            .Setup(s => s.PutObjectAsync(It.IsAny<PutObjectRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PutObjectResponse());

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["S3_AUDIT_BUCKET"] = "my-audit-bucket"
            })
            .Build();

        var exporter = new S3AuditExporter(mockS3.Object, config);

        using var stream = new MemoryStream(new byte[] { 1, 2, 3 });
        await exporter.UploadAsync("exports/2024/test.zip", stream);

        mockS3.Verify(s => s.PutObjectAsync(
            It.Is<PutObjectRequest>(r =>
                r.BucketName == "my-audit-bucket" &&
                r.Key == "exports/2024/test.zip" &&
                r.ContentType == "application/zip" &&
                r.InputStream == stream),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task DefaultBucket_UsesVezhaAudit()
    {
        var mockS3 = new Mock<IAmazonS3>();
        mockS3
            .Setup(s => s.PutObjectAsync(It.IsAny<PutObjectRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PutObjectResponse());

        // No S3_AUDIT_BUCKET configured, should use default "vezha-audit"
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>())
            .Build();

        var exporter = new S3AuditExporter(mockS3.Object, config);

        using var stream = new MemoryStream(new byte[] { 1, 2, 3 });
        await exporter.UploadAsync("test.zip", stream);

        mockS3.Verify(s => s.PutObjectAsync(
            It.Is<PutObjectRequest>(r => r.BucketName == "vezha-audit"),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task ConfiguredBucket_UsesConfigValue()
    {
        var mockS3 = new Mock<IAmazonS3>();
        mockS3
            .Setup(s => s.PutObjectAsync(It.IsAny<PutObjectRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PutObjectResponse());

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["S3_AUDIT_BUCKET"] = "custom-bucket-name"
            })
            .Build();

        var exporter = new S3AuditExporter(mockS3.Object, config);

        using var stream = new MemoryStream(new byte[] { 1, 2, 3 });
        await exporter.UploadAsync("test.zip", stream);

        mockS3.Verify(s => s.PutObjectAsync(
            It.Is<PutObjectRequest>(r => r.BucketName == "custom-bucket-name"),
            It.IsAny<CancellationToken>()), Times.Once);
    }
}
