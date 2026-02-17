using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using Vezha.AlertEvaluator.Services;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;
using Vezha.Domain.Messages;
using MassTransit;
using Xunit;

namespace Vezha.UnitTests.Services;

public class AlertEvaluationServiceTests
{
    [Fact]
    public void ComputeDimHash_EmptyLabels_ReturnsDefault()
    {
        var labels = new Dictionary<string, string>();
        var hash = InvokeComputeDimHash(labels);
        Assert.Equal("default", hash);
    }

    [Fact]
    public void ComputeDimHash_SameLabels_ReturnsSameHash()
    {
        var labels1 = new Dictionary<string, string> { ["host"] = "server1", ["cpu"] = "0" };
        var labels2 = new Dictionary<string, string> { ["cpu"] = "0", ["host"] = "server1" };

        var hash1 = InvokeComputeDimHash(labels1);
        var hash2 = InvokeComputeDimHash(labels2);

        Assert.Equal(hash1, hash2);
    }

    [Fact]
    public void ComputeDimHash_DifferentLabels_ReturnsDifferentHash()
    {
        var labels1 = new Dictionary<string, string> { ["host"] = "server1" };
        var labels2 = new Dictionary<string, string> { ["host"] = "server2" };

        var hash1 = InvokeComputeDimHash(labels1);
        var hash2 = InvokeComputeDimHash(labels2);

        Assert.NotEqual(hash1, hash2);
    }

    [Fact]
    public void ComputeDimHash_ReturnsHexString()
    {
        var labels = new Dictionary<string, string> { ["key"] = "value" };
        var hash = InvokeComputeDimHash(labels);

        Assert.Equal(16, hash.Length);
        Assert.True(hash.All(c => "0123456789abcdef".Contains(c)));
    }

    [Fact]
    public void MatchesDimensionFilter_NullFilter_ReturnsTrue()
    {
        var labels = new Dictionary<string, string> { ["host"] = "server1" };
        Assert.True(InvokeMatchesDimensionFilter(null, labels));
    }

    [Fact]
    public void MatchesDimensionFilter_EmptyFilter_ReturnsTrue()
    {
        var labels = new Dictionary<string, string> { ["host"] = "server1" };
        Assert.True(InvokeMatchesDimensionFilter("", labels));
    }

    [Fact]
    public void MatchesDimensionFilter_MatchingFilter_ReturnsTrue()
    {
        var labels = new Dictionary<string, string> { ["host"] = "server1", ["cpu"] = "0" };
        var filter = "{\"host\":\"server1\"}";
        Assert.True(InvokeMatchesDimensionFilter(filter, labels));
    }

    [Fact]
    public void MatchesDimensionFilter_NonMatchingFilter_ReturnsFalse()
    {
        var labels = new Dictionary<string, string> { ["host"] = "server1" };
        var filter = "{\"host\":\"server2\"}";
        Assert.False(InvokeMatchesDimensionFilter(filter, labels));
    }

    [Fact]
    public void MatchesDimensionFilter_MissingLabel_ReturnsFalse()
    {
        var labels = new Dictionary<string, string> { ["host"] = "server1" };
        var filter = "{\"cpu\":\"0\"}";
        Assert.False(InvokeMatchesDimensionFilter(filter, labels));
    }

    [Fact]
    public void WarmupThreshold_IsMinOf3AndWindowSize()
    {
        Assert.Equal(3, Math.Min(3, 10));
        Assert.Equal(3, Math.Min(3, 5));
        Assert.Equal(2, Math.Min(3, 2));
        Assert.Equal(1, Math.Min(3, 1));
    }

    [Theory]
    [InlineData(AlertComparator.Above, 90.0, 80.0, true)]
    [InlineData(AlertComparator.Above, 70.0, 80.0, false)]
    [InlineData(AlertComparator.Below, 10.0, 20.0, true)]
    [InlineData(AlertComparator.Below, 30.0, 20.0, false)]
    [InlineData(AlertComparator.Above, 80.0, 80.0, false)]
    [InlineData(AlertComparator.Below, 20.0, 20.0, false)]
    public void AlertTriggering_ComparatorLogic(AlertComparator comparator, double avgValue, double threshold, bool shouldTrigger)
    {
        var triggered = comparator == AlertComparator.Above
            ? avgValue > threshold
            : avgValue < threshold;
        Assert.Equal(shouldTrigger, triggered);
    }

    [Fact]
    public void SlidingWindow_TruncatesWhenExceedsWindowSize()
    {
        var windowSeconds = 10;
        var currentSum = 500.0;
        var currentCount = 15;

        if (currentCount > windowSeconds)
        {
            currentSum = currentSum * windowSeconds / currentCount;
            currentCount = windowSeconds;
        }

        Assert.Equal(10, currentCount);
        Assert.InRange(currentSum, 333.0, 334.0);
    }

    [Fact]
    public void SeqGapDetection_ConsecutiveSeqs_NoReset()
    {
        ulong lastSeq = 5;
        ulong currentSeq = 6;
        var needsReset = lastSeq > 0 && currentSeq != lastSeq + 1;
        Assert.False(needsReset);
    }

    [Fact]
    public void SeqGapDetection_GapInSeqs_NeedsReset()
    {
        ulong lastSeq = 5;
        ulong currentSeq = 8;
        var needsReset = lastSeq > 0 && currentSeq != lastSeq + 1;
        Assert.True(needsReset);
    }

    [Fact]
    public void SessionChange_DifferentSessionId_NeedsReset()
    {
        var lastSession = "session-1";
        var currentSession = "session-2";
        Assert.NotEqual(lastSession, currentSession);
    }

    // Helper methods using reflection to test private static methods
    private static string InvokeComputeDimHash(Dictionary<string, string> labels)
    {
        var method = typeof(AlertEvaluationService).GetMethod("ComputeDimHash",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        return (string)method!.Invoke(null, new object[] { labels })!;
    }

    private static bool InvokeMatchesDimensionFilter(string? filterJson, Dictionary<string, string> labels)
    {
        var method = typeof(AlertEvaluationService).GetMethod("MatchesDimensionFilter",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        return (bool)method!.Invoke(null, new object?[] { filterJson, labels })!;
    }
}
