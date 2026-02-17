using MassTransit;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;

namespace Vezha.AuditExport.Consumers;

public class AuditAppendConsumer : IConsumer<AuditAppend>
{
    private readonly IServiceScopeFactory _scopeFactory;

    public AuditAppendConsumer(IServiceScopeFactory scopeFactory)
    {
        _scopeFactory = scopeFactory;
    }

    public async Task Consume(ConsumeContext<AuditAppend> context)
    {
        var msg = context.Message;
        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IBusinessDbContext>();

        Enum.TryParse<ActorType>(msg.ActorType, true, out var actorType);
        Enum.TryParse<AuditAction>(msg.Action, true, out var action);

        db.AuditLogs.Add(new AuditLog
        {
            Id = Guid.NewGuid(),
            ClusterId = msg.ClusterId,
            ActorType = actorType,
            ActorId = msg.ActorId,
            Action = action,
            ResourceType = msg.ResourceType,
            ResourceId = msg.ResourceId,
            MetadataJson = msg.MetadataJson,
            Ip = msg.Ip,
            CreatedAt = msg.Timestamp
        });

        await db.SaveChangesAsync(context.CancellationToken);
    }
}
