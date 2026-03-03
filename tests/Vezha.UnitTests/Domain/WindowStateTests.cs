using Vezha.Domain.Interfaces;
using Xunit;

namespace Vezha.UnitTests.Domain;

public class WindowStateTests
{
    [Fact]
    public void WindowState_RecordEquality()
    {
        var state1 = new WindowState(Sum: 100.0, Count: 10, WindowSize: 10, Idx: 0, LastSessionId: "s1", LastSeq: 5, Ring: Array.Empty<double>());
        var state2 = new WindowState(Sum: 100.0, Count: 10, WindowSize: 10, Idx: 0, LastSessionId: "s1", LastSeq: 5, Ring: Array.Empty<double>());

        Assert.Equal(state1, state2);
    }

    [Fact]
    public void WindowState_RecordInequality_DifferentSum()
    {
        var state1 = new WindowState(Sum: 100.0, Count: 10, WindowSize: 10, Idx: 0, LastSessionId: "s1", LastSeq: 5, Ring: Array.Empty<double>());
        var state2 = new WindowState(Sum: 200.0, Count: 10, WindowSize: 10, Idx: 0, LastSessionId: "s1", LastSeq: 5, Ring: Array.Empty<double>());

        Assert.NotEqual(state1, state2);
    }

    [Fact]
    public void WindowState_NullSessionId()
    {
        var state = new WindowState(Sum: 0, Count: 0, WindowSize: 10, Idx: 0, LastSessionId: null, LastSeq: 0, Ring: Array.Empty<double>());
        Assert.Null(state.LastSessionId);
    }

    [Fact]
    public void WindowState_Average_Calculation()
    {
        var state = new WindowState(Sum: 250.0, Count: 5, WindowSize: 10, Idx: 0, LastSessionId: "s1", LastSeq: 5, Ring: Array.Empty<double>());
        var avg = state.Sum / state.Count;
        Assert.Equal(50.0, avg);
    }

    [Fact]
    public void WindowState_ZeroCount_NoAverage()
    {
        var state = new WindowState(Sum: 0.0, Count: 0, WindowSize: 10, Idx: 0, LastSessionId: "s1", LastSeq: 0, Ring: Array.Empty<double>());
        Assert.Equal(0, state.Count);
    }

    [Fact]
    public void MintedCertificate_RecordCreation()
    {
        var cert = new MintedCertificate(
            CertPem: new byte[] { 1, 2, 3 },
            KeyPem: new byte[] { 4, 5, 6 },
            CaChainPem: new byte[] { 7, 8, 9 },
            NotBefore: DateTime.UtcNow,
            NotAfter: DateTime.UtcNow.AddYears(1),
            Serial: "abc123"
        );

        Assert.Equal(3, cert.CertPem.Length);
        Assert.Equal(3, cert.KeyPem.Length);
        Assert.Equal(3, cert.CaChainPem.Length);
        Assert.Equal("abc123", cert.Serial);
        Assert.True(cert.NotAfter > cert.NotBefore);
    }

    [Fact]
    public void GeoIpResult_RecordEquality()
    {
        var r1 = new GeoIpResult("EU", "UA", "30", "Kyiv");
        var r2 = new GeoIpResult("EU", "UA", "30", "Kyiv");

        Assert.Equal(r1, r2);
    }
}
