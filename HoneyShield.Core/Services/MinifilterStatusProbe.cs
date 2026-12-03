using System.Runtime.InteropServices;
using HoneyShield.Core.Models;
using Microsoft.Win32;

namespace HoneyShield.Core.Services;

public sealed partial class MinifilterStatusProbe
{
    internal sealed record MinifilterProbeSnapshot(
        bool ServiceRegistered,
        bool DriverRunning,
        bool CommunicationPortReachable,
        string? ImagePath = null);

    private const string ServiceName = "HoneyShieldMinifilter";
    private const string ServiceRegKey = @"SYSTEM\CurrentControlSet\Services\HoneyShieldMinifilter";
    private const string FilterPortName = @"\HoneyShieldFilterPort";
    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const uint SERVICE_RUNNING = 0x00000004;

    private readonly Func<MinifilterProbeSnapshot> _probeProvider;

    public MinifilterStatusProbe()
        : this(ProbeWindowsHost)
    {
    }

    internal MinifilterStatusProbe(Func<MinifilterProbeSnapshot> probeOverride)
    {
        _probeProvider = probeOverride;
    }

    public KernelSensorStatus Probe()
    {
        MinifilterProbeSnapshot snap = _probeProvider();

        if (snap.DriverRunning || snap.CommunicationPortReachable)
        {
            string portDetail = snap.CommunicationPortReachable
                ? "İletişim portu (\\HoneyShieldFilterPort) bağlı."
                : "Sürücü servisi çalışıyor.";
            return new KernelSensorStatus(
                MinifilterInstalled: true,
                ModeDisplayName: "Minifilter Pre-Op Aktif (IRP_MJ_CREATE)",
                Details: $"HoneyShieldMinifilter çekirdek sürücüsü aktif; dosya açılışları pre-operation aşamasında engellenebilir. {portDetail}");
        }

        if (snap.ServiceRegistered)
        {
            return new KernelSensorStatus(
                MinifilterInstalled: true,
                ModeDisplayName: "ETW Post-Open (Minifilter Kayıtlı/Pasif)",
                Details: $"HoneyShieldMinifilter servisi kayıtlı ({snap.ImagePath ?? ServiceName}) ancak şu anda çalışmıyor; algılama ETW Post-Open + NtSuspendProcess üzerinden sürüyor.");
        }

        return new KernelSensorStatus(
            MinifilterInstalled: false,
            ModeDisplayName: "ETW Post-Open + NtSuspendProcess (Çekirdek Minifilter Kurulu Değil)",
            Details: "Çekirdek Minifilter sürücüsü (HoneyShieldMinifilter) kurulu değil. Mevcut koruma ETW çekirdek olaylarını dosya açıldıktan milisaniyeler sonra yakalar ve süreci NtSuspendProcess ile dondurur. Gerçek Pre-Operation (IRP_MJ_CREATE) engelleme için WDK ile derlenmiş ve EV kod imzalı sürücü gerekir (referans kaynak: HoneyShield.Driver/).");
    }

    private static MinifilterProbeSnapshot ProbeWindowsHost()
    {
        bool serviceRegistered = false;
        string? imagePath = null;
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(ServiceRegKey, writable: false);
            if (key is not null)
            {
                serviceRegistered = true;
                imagePath = key.GetValue("ImagePath")?.ToString();
            }
        }
        catch
        {

        }

        bool driverRunning = QueryServiceRunningState(ServiceName);
        bool portReachable = ProbeFilterCommunicationPort(FilterPortName);

        return new MinifilterProbeSnapshot(
            ServiceRegistered: serviceRegistered,
            DriverRunning: driverRunning,
            CommunicationPortReachable: portReachable,
            ImagePath: imagePath);
    }

    private static bool QueryServiceRunningState(string serviceName)
    {
        IntPtr scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
            return false;

        try
        {
            IntPtr svc = OpenService(scm, serviceName, SERVICE_QUERY_STATUS);
            if (svc == IntPtr.Zero)
                return false;

            try
            {
                if (QueryServiceStatus(svc, out SERVICE_STATUS status))
                    return status.dwCurrentState == SERVICE_RUNNING;
                return false;
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private static bool ProbeFilterCommunicationPort(string portName)
    {
        try
        {
            int hr = FilterConnectCommunicationPort(portName, 0, IntPtr.Zero, 0, IntPtr.Zero, out IntPtr portHandle);
            if (hr == 0 && portHandle != IntPtr.Zero && portHandle != new IntPtr(-1))
            {
                CloseHandle(portHandle);
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr OpenSCManager(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceStatus(IntPtr hService, out SERVICE_STATUS lpServiceStatus);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(IntPtr hSCObject);

    [LibraryImport("fltlib.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int FilterConnectCommunicationPort(
        string lpPortName,
        uint dwOptions,
        IntPtr lpContext,
        ushort wSizeOfContext,
        IntPtr lpSecurityAttributes,
        out IntPtr hPort);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr hObject);
}
