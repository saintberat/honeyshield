using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class DevicePathMapperTests
{
    private static DevicePathMapper CreateMapper() =>
        new(
            () => new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"\Device\HarddiskVolume1"] = "D:",
                [@"\Device\HarddiskVolume10"] = "E:",
                [@"\Device\HarddiskVolume3"] = "C:"
            },
            @"C:\Windows");

    [Fact]
    public void NormalizePath_MapsNtDevicePathToDriveLetter()
    {
        var mapper = CreateMapper();
        string actual = mapper.NormalizePath(@"\Device\HarddiskVolume3\Users\admin\Desktop\passwords.txt");
        Assert.Equal(@"C:\Users\admin\Desktop\passwords.txt", actual);
    }

    [Fact]
    public void NormalizePath_PrefersLongestDevicePrefix_Volume10VsVolume1()
    {
        var mapper = CreateMapper();
        string actual = mapper.NormalizePath(@"\Device\HarddiskVolume10\Backups\secret.txt");
        Assert.Equal(@"E:\Backups\secret.txt", actual);
    }

    [Fact]
    public void NormalizePath_HandlesDosPrefixesAndSystemRoot()
    {
        var mapper = CreateMapper();
        Assert.Equal(@"C:\Temp\a.txt", mapper.NormalizePath(@"\??\C:/Temp/a.txt"));
        Assert.Equal(@"C:\Temp\b.txt", mapper.NormalizePath(@"\\?\C:\Temp\b.txt"));
        Assert.Equal(@"C:\Windows\System32\cmd.exe", mapper.NormalizePath(@"\SystemRoot\System32\cmd.exe"));
    }
}
