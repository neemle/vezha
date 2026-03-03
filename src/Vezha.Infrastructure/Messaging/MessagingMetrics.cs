using Prometheus;

namespace Vezha.Infrastructure.Messaging;

public static class MessagingMetrics
{
    private static readonly Histogram QueueLag = Metrics
        .CreateHistogram(
            "vezha_queue_lag_seconds",
            "Time between message publish and consume (queue lag)",
            new HistogramConfiguration
            {
                LabelNames = new[] { "queue" },
                Buckets = Histogram.ExponentialBuckets(0.001, 2, 15)
            });

    public static void ObserveQueueLag(
        DateTime? sentTime, string? queue)
    {
        if (sentTime is null)
            return;

        var lagSeconds = (DateTime.UtcNow - sentTime.Value).TotalSeconds;
        if (lagSeconds < 0)
            lagSeconds = 0;

        QueueLag.WithLabels(queue).Observe(lagSeconds);
    }
}
