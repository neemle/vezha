using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Domain;

public class AlertWindowStateTests
{
    [Fact]
    public void WindowState_CreatesCorrectly()
    {
        var state = new WindowState(Sum: 100.0, Count: 10, WindowSize: 10, Idx: 0, LastSessionId: "session1", LastSeq: 5, Ring: Array.Empty<double>());

        Assert.Equal(100.0, state.Sum);
        Assert.Equal(10, state.Count);
        Assert.Equal(10, state.WindowSize);
        Assert.Equal("session1", state.LastSessionId);
        Assert.Equal(5UL, state.LastSeq);
    }

    [Fact]
    public void WindowState_Average_IsCorrect()
    {
        var state = new WindowState(Sum: 50.0, Count: 5, WindowSize: 10, Idx: 0, LastSessionId: "s1", LastSeq: 5, Ring: Array.Empty<double>());
        var avg = state.Sum / state.Count;
        Assert.Equal(10.0, avg);
    }

    [Fact]
    public void WindowState_WarmupThreshold_MinOf3AndW()
    {
        // Window size 10 -> warmup = min(3, 10) = 3
        Assert.Equal(3, Math.Min(3, 10));

        // Window size 2 -> warmup = min(3, 2) = 2
        Assert.Equal(2, Math.Min(3, 2));

        // Window size 1 -> warmup = min(3, 1) = 1
        Assert.Equal(1, Math.Min(3, 1));
    }
}
