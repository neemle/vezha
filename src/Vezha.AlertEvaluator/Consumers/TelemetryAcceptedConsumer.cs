using MassTransit;
using Vezha.Domain.Messages;
using Vezha.AlertEvaluator.Services;
using Vezha.Domain.Interfaces;

namespace Vezha.AlertEvaluator.Consumers;

public class TelemetryAcceptedConsumer : IConsumer<TelemetryAccepted>
{
    private static readonly Prometheus.Counter TelemetryProcessedTotal = Prometheus.Metrics
        .CreateCounter("vezha_telemetry_processed_total", "Total telemetry messages processed by alert evaluator");
    private static readonly Prometheus.Counter IncidentsCreatedTotal = Prometheus.Metrics
        .CreateCounter("vezha_incidents_created_total", "Total incidents created by alert evaluator");

    private readonly AlertEvaluationService _evaluationService;
    private readonly IMetricsWriter _metricsWriter;
    private readonly ILogger<TelemetryAcceptedConsumer> _logger;

    public TelemetryAcceptedConsumer(
        AlertEvaluationService evaluationService,
        IMetricsWriter metricsWriter,
        ILogger<TelemetryAcceptedConsumer> logger)
    {
        _evaluationService = evaluationService;
        _metricsWriter = metricsWriter;
        _logger = logger;
    }

    public async Task Consume(ConsumeContext<TelemetryAccepted> context)
    {
        TelemetryProcessedTotal.Inc();
        var msg = context.Message;

        // Write host metrics to TimescaleDB
        var hostRows = msg.Metrics.Select(m => new Domain.Interfaces.HostMetricRow(
            msg.Timestamp, msg.ServerId, m.MetricKey,
            m.Labels.Count > 0 ? System.Text.Json.JsonSerializer.Serialize(m.Labels) : null,
            m.Value)).ToList();

        await _metricsWriter.WriteHostMetricsAsync(hostRows, context.CancellationToken);

        // Write process metrics
        var processRows = msg.ProcessGroups
            .SelectMany(pg => pg.Metrics.Select(m => new Domain.Interfaces.ProcessMetricRow(
                msg.Timestamp, msg.ServerId, pg.GroupKind, pg.GroupId,
                pg.Labels.Count > 0 ? System.Text.Json.JsonSerializer.Serialize(pg.Labels) : null,
                m.MetricKey, m.Value)))
            .ToList();

        if (processRows.Count > 0)
            await _metricsWriter.WriteProcessMetricsAsync(processRows, context.CancellationToken);

        // Evaluate alert rules
        await _evaluationService.EvaluateAsync(msg, context.CancellationToken);
    }
}
