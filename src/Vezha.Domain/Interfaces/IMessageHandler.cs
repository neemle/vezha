namespace Vezha.Domain.Interfaces;

public interface IMessageHandler<T> where T : class
{
    Task HandleAsync(T message, DateTime sentTime, CancellationToken ct);
}
