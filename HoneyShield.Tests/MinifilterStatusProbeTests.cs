using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class MinifilterStatusProbeTests
{
    [Fact]
    public void Probe_ReportsHonestEtwModeAndWdkNoticeWhenMinifilterAbsent()
    {
        var probe = new MinifilterStatusProbe(() => new MinifilterStatusProbe.MinifilterProbeSnapshot(
            ServiceRegistered: false,
            DriverRunning: false,
            CommunicationPortReachable: false));

        var status = probe.Probe();
        Assert.False(status.MinifilterInstalled);
        Assert.Contains("ETW Post-Open", status.ModeDisplayName);
        Assert.Contains("WDK", status.Details);
        Assert.Contains("EV", status.Details);
    }

    [Fact]
    public void Probe_ReportsPassiveWhenRegisteredButStopped()
    {
        var probe = new MinifilterStatusProbe(() => new MinifilterStatusProbe.MinifilterProbeSnapshot(
            ServiceRegistered: true,
            DriverRunning: false,
            CommunicationPortReachable: false,
            ImagePath: @"system32\drivers\HoneyShieldFilter.sys"));

        var status = probe.Probe();
        Assert.True(status.MinifilterInstalled);
        Assert.Contains("Kayıtlı/Pasif", status.ModeDisplayName);
    }

    [Fact]
    public void Probe_ReportsPreOpActiveWhenRunningOrPortConnected()
    {
        var probe = new MinifilterStatusProbe(() => new MinifilterStatusProbe.MinifilterProbeSnapshot(
            ServiceRegistered: true,
            DriverRunning: true,
            CommunicationPortReachable: true));

        var status = probe.Probe();
        Assert.True(status.MinifilterInstalled);
        Assert.Contains("IRP_MJ_CREATE", status.ModeDisplayName);
    }
}
