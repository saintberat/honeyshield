using System.Xml.Linq;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class StartupTaskServiceTests
{
    [Fact]
    public void BuildTaskXml_ContainsLocaleIndependentLogonHighestAvailableAndBatteryFlags()
    {
        var svc = new StartupTaskService("HoneyShieldAutoStart", (_, _) => (0, "", ""), () => true);
        string xml = svc.BuildTaskXml(@"C:\Program Files\HoneyShield\HoneyShield.App.exe");

        var doc = XDocument.Parse(xml);
        Assert.Equal("LogonTrigger", doc.Descendants().First(e => e.Name.LocalName == "LogonTrigger").Name.LocalName);
        Assert.Equal("InteractiveToken", doc.Descendants().First(e => e.Name.LocalName == "LogonType").Value);
        Assert.Equal("HighestAvailable", doc.Descendants().First(e => e.Name.LocalName == "RunLevel").Value);
        Assert.Equal("--minimized", doc.Descendants().First(e => e.Name.LocalName == "Arguments").Value);
        Assert.Equal("PT0S", doc.Descendants().First(e => e.Name.LocalName == "ExecutionTimeLimit").Value);
        Assert.Equal("false", doc.Descendants().First(e => e.Name.LocalName == "DisallowStartIfOnBatteries").Value);
        Assert.Equal("false", doc.Descendants().First(e => e.Name.LocalName == "StopIfGoingOnBatteries").Value);
    }

    [Fact]
    public void Enable_FailsCleanlyWhenNotElevated()
    {
        bool invoked = false;
        var svc = new StartupTaskService(
            "HoneyShieldAutoStart",
            (_, _) =>
            {
                invoked = true;
                return (0, "", "");
            },
            () => false);

        bool ok = svc.Enable(@"C:\Tools\HoneyShield.App.exe", out string msg);
        Assert.False(ok);
        Assert.False(invoked);
        Assert.Contains("Yönetici", msg, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void EnableIsEnabledDisable_WorkViaXmlSchtasksRunner()
    {
        string? registeredXml = null;
        var commands = new List<string>();

        var svc = new StartupTaskService(
            "HoneyShieldAutoStart",
            (exe, args) =>
            {
                commands.Add($"{exe} {args}");
                if (args.Contains("/Create", StringComparison.OrdinalIgnoreCase))
                {
                    int xmlIdx = args.IndexOf("/XML \"", StringComparison.OrdinalIgnoreCase);
                    int start = xmlIdx + 6;
                    int end = args.IndexOf('"', start);
                    string xmlFile = args[start..end];
                    registeredXml = File.ReadAllText(xmlFile);
                    return (0, "SUCCESS", "");
                }
                if (args.Contains("/Query", StringComparison.OrdinalIgnoreCase))
                {
                    return registeredXml is not null ? (0, registeredXml, "") : (1, "", "ERROR: Not found");
                }
                if (args.Contains("/Delete", StringComparison.OrdinalIgnoreCase))
                {
                    registeredXml = null;
                    return (0, "SUCCESS", "");
                }
                return (1, "", "Unknown");
            },
            () => true);

        Assert.False(svc.IsEnabled());

        Assert.True(svc.Enable(@"C:\Apps\HoneyShield\HoneyShield.App.exe", out _));
        Assert.True(svc.IsEnabled());
        Assert.Contains(commands, c => c.Contains("/Create /TN \"HoneyShieldAutoStart\"", StringComparison.OrdinalIgnoreCase));

        Assert.False(svc.SyncPathIfEnabled(@"C:\Apps\HoneyShield\HoneyShield.App.exe"));

        Assert.True(svc.SyncPathIfEnabled(@"D:\Moved\HoneyShield\HoneyShield.App.exe"));
        Assert.Contains(@"D:\Moved\HoneyShield\HoneyShield.App.exe", registeredXml!);

        Assert.True(svc.Disable(out _));
        Assert.False(svc.IsEnabled());
    }

    [Fact]
    public void RunSchtasks_ConcurrentStdOutAndStdErr_DoesNotDeadlock()
    {

        string payloadCmd =
            "/c powershell -NoProfile -Command \"$s='X'*20000; [Console]::Error.WriteLine($s); [Console]::Out.WriteLine($s)\"";

        var (exitCode, stdOut, stdErr) = StartupTaskService.RunSchtasks("cmd.exe", payloadCmd);

        Assert.Equal(0, exitCode);
        Assert.True(stdOut.Length >= 20_000);
        Assert.True(stdErr.Length >= 20_000);
    }
}
