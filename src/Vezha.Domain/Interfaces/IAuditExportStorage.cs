namespace Vezha.Domain.Interfaces;

public interface IAuditExportStorage
{
    Task UploadAsync(string objectKey, Stream zipStream, CancellationToken ct = default);
}
