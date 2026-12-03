using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using HoneyShield.Core.Models;

namespace HoneyShield.Core.Native;

public static partial class Win32ProcessNative
{
    private const uint PROCESS_TERMINATE = 0x0001;
    private const uint PROCESS_DUP_HANDLE = 0x0040;
    private const uint PROCESS_SUSPEND_RESUME = 0x0800;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const int SystemExtendedHandleInformation = 64;
    private const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);
    private const uint DUPLICATE_SAME_ACCESS = 0x0002;
    private const uint FILE_READ_ATTRIBUTES = 0x0080;
    private const uint FILE_TYPE_DISK = 0x0001;
    private const uint FILE_NAME_NORMALIZED = 0x0;
    private const uint VOLUME_NAME_DOS = 0x0;
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    private const int ERROR_SUCCESS = 0;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    private static readonly Guid WintrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 0x00000001;
    private const uint WTD_STATEACTION_CLOSE = 0x00000002;
    private const uint WTD_SAFER_FLAG = 0x00000100;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr hObject);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, [Out] char[] lpExeName, ref int lpdwSize);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint QueryDosDevice(string? lpDeviceName, [Out] char[] lpTargetPath, uint ucchMax);

    [LibraryImport("ntdll.dll")]
    private static partial int NtSuspendProcess(IntPtr processHandle);

    [LibraryImport("ntdll.dll")]
    private static partial int NtResumeProcess(IntPtr processHandle);

    [LibraryImport("ntdll.dll")]
    private static partial int NtQuerySystemInformation(
        int systemInformationClass,
        IntPtr systemInformation,
        uint systemInformationLength,
        out uint returnLength);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(
        IntPtr hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [LibraryImport("kernel32.dll")]
    private static partial IntPtr GetCurrentProcess();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateHandle(
        IntPtr hSourceProcessHandle,
        IntPtr hSourceHandle,
        IntPtr hTargetProcessHandle,
        out IntPtr lpTargetHandle,
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwOptions);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetFileType(IntPtr hFile);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetFinalPathNameByHandle(
        IntPtr hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", EntryPoint = "Process32NextW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        string? pwszHashAlgorithm,
        IntPtr pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin,
        IntPtr hFile,
        ref uint pcbHash,
        [Out] byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin,
        [In] byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo,
        ref CATALOG_INFO psCatInfo,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr hCatAdmin,
        IntPtr hCatInfo,
        uint dwFlags);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr TokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES NewState,
        uint BufferLength,
        IntPtr PreviousState,
        IntPtr ReturnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID_AND_ATTRIBUTES
    {
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privilege;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
    {
        public UIntPtr Object;
        public UIntPtr UniqueProcessId;
        public UIntPtr HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    public static bool IsCurrentProcessElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static Dictionary<string, string> QueryAllDosDeviceMappings()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var buffer = new char[1024];

        for (char drive = 'A'; drive <= 'Z'; drive++)
        {
            string driveLetter = $"{drive}:";
            uint length = QueryDosDevice(driveLetter, buffer, (uint)buffer.Length);
            if (length == 0)
                continue;

            int nullIndex = Array.IndexOf(buffer, '\0', 0, (int)length);
            int targetLength = nullIndex >= 0 ? nullIndex : (int)length;
            if (targetLength <= 0)
                continue;

            string devicePath = new string(buffer, 0, targetLength).TrimEnd('\\');
            if (!string.IsNullOrWhiteSpace(devicePath))
            {
                map[devicePath] = driveLetter;
            }
        }

        return map;
    }

    public static string? TryGetProcessImagePath(int pid)
    {
        if (pid <= 4)
            return null;

        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero)
            return null;

        try
        {
            var buffer = new char[1024];
            int size = buffer.Length;
            if (QueryFullProcessImageName(handle, 0, buffer, ref size) && size > 0)
            {
                return new string(buffer, 0, size);
            }

            return null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static bool TryGetProcessCreationTimeUtc(int pid, out DateTime creationTimeUtc)
    {
        creationTimeUtc = default;
        if (pid <= 4)
            return false;

        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero)
            return false;

        try
        {
            if (GetProcessTimes(handle, out long creationTime, out _, out _, out _) && creationTime > 0)
            {
                creationTimeUtc = DateTime.FromFileTimeUtc(creationTime);
                return true;
            }

            return false;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    internal static bool TryEnableSeDebugPrivilege()
    {
        IntPtr tokenHandle = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out tokenHandle)
                || tokenHandle == IntPtr.Zero)
            {
                return false;
            }

            if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out LUID luid))
                return false;

            var tp = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Privilege = new LUID_AND_ATTRIBUTES
                {
                    Luid = luid,
                    Attributes = SE_PRIVILEGE_ENABLED
                }
            };

            if (!AdjustTokenPrivileges(tokenHandle, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                return false;

            return Marshal.GetLastWin32Error() == ERROR_SUCCESS;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (tokenHandle != IntPtr.Zero)
                CloseHandle(tokenHandle);
        }
    }

    public static unsafe IReadOnlyList<(int Pid, ulong FileObject, string Path)> EnumerateOpenDiskFileHandles()
    {
        _ = TryEnableSeDebugPrivilege();
        var results = new List<(int Pid, ulong FileObject, string Path)>();

        string? probeFilePath = Environment.ProcessPath;
        bool deleteTempProbe = false;
        if (string.IsNullOrWhiteSpace(probeFilePath) || !File.Exists(probeFilePath))
        {
            probeFilePath = Path.Combine(Path.GetTempPath(), $"hs_handle_probe_{Guid.NewGuid():N}.tmp");
            File.WriteAllBytes(probeFilePath, []);
            deleteTempProbe = true;
        }

        try
        {
            using var selfFileHandle = File.OpenHandle(probeFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            ulong selfHandleValue = unchecked((ulong)selfFileHandle.DangerousGetHandle().ToInt64());
            ulong selfPid = (ulong)(uint)Environment.ProcessId;

            uint bufferSize = 4 * 1024 * 1024;
            const uint maxBufferSize = 128 * 1024 * 1024;
            IntPtr buffer = Marshal.AllocHGlobal((int)bufferSize);

            try
            {
                int status;
                while (true)
                {
                    status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, bufferSize, out uint returnLength);
                    if (status == 0)
                        break;

                    if (status != STATUS_INFO_LENGTH_MISMATCH)
                        return results;

                    uint nextSize = Math.Max(bufferSize * 2, returnLength + 65536);
                    if (nextSize > maxBufferSize || nextSize <= bufferSize)
                        return results;

                    Marshal.FreeHGlobal(buffer);
                    buffer = IntPtr.Zero;
                    bufferSize = nextSize;
                    buffer = Marshal.AllocHGlobal((int)bufferSize);
                }

                int headerSize = IntPtr.Size * 2;
                int entrySize = sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX);
                if (bufferSize < headerSize)
                    return results;

                ulong declaredCount = (*(UIntPtr*)buffer).ToUInt64();
                ulong maxPossible = (ulong)((bufferSize - (uint)headerSize) / (uint)entrySize);
                long entryCount = (long)Math.Min(declaredCount, maxPossible);
                byte* entriesBase = (byte*)buffer + headerSize;

                ushort? fileObjectTypeIndex = null;
                for (long i = 0; i < entryCount; i++)
                {
                    var entry = *(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX*)(entriesBase + i * entrySize);
                    if (entry.UniqueProcessId.ToUInt64() == selfPid && entry.HandleValue.ToUInt64() == selfHandleValue)
                    {
                        fileObjectTypeIndex = entry.ObjectTypeIndex;
                        break;
                    }
                }

                if (!fileObjectTypeIndex.HasValue)
                    return results;

                ushort targetType = fileObjectTypeIndex.Value;
                IntPtr currentProcess = GetCurrentProcess();
                var processHandleCache = new Dictionary<int, IntPtr>();
                var pathBuffer = new char[1024];

                try
                {
                    for (long i = 0; i < entryCount; i++)
                    {
                        var entry = *(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX*)(entriesBase + i * entrySize);
                        if (entry.ObjectTypeIndex != targetType || entry.Object == UIntPtr.Zero)
                            continue;

                        ulong pidU64 = entry.UniqueProcessId.ToUInt64();
                        if (pidU64 <= 4 || pidU64 > int.MaxValue)
                            continue;

                        int pid = (int)pidU64;
                        if (pid == Environment.ProcessId)
                            continue;

                        if (!processHandleCache.TryGetValue(pid, out IntPtr hSourceProc))
                        {
                            hSourceProc = OpenProcess(PROCESS_DUP_HANDLE, false, pid);
                            processHandleCache[pid] = hSourceProc;
                        }

                        if (hSourceProc == IntPtr.Zero)
                            continue;

                        IntPtr sourceHandle = unchecked((IntPtr)(long)entry.HandleValue.ToUInt64());
                        IntPtr hDup = IntPtr.Zero;
                        bool duplicated = DuplicateHandle(
                            hSourceProc,
                            sourceHandle,
                            currentProcess,
                            out hDup,
                            0,
                            false,
                            DUPLICATE_SAME_ACCESS);

                        if (!duplicated || hDup == IntPtr.Zero)
                        {
                            duplicated = DuplicateHandle(
                                hSourceProc,
                                sourceHandle,
                                currentProcess,
                                out hDup,
                                FILE_READ_ATTRIBUTES,
                                false,
                                0);
                        }

                        if (!duplicated || hDup == IntPtr.Zero)
                            continue;

                        try
                        {

                            if (GetFileType(hDup) != FILE_TYPE_DISK)
                                continue;

                            uint chars = GetFinalPathNameByHandle(hDup, pathBuffer, (uint)pathBuffer.Length, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED);
                            if (chars > 0 && chars < pathBuffer.Length)
                            {
                                string path = new string(pathBuffer, 0, (int)chars);
                                results.Add((pid, entry.Object.ToUInt64(), path));
                            }
                        }
                        finally
                        {
                            CloseHandle(hDup);
                        }
                    }
                }
                finally
                {
                    foreach (IntPtr hProc in processHandleCache.Values)
                    {
                        if (hProc != IntPtr.Zero)
                            CloseHandle(hProc);
                    }
                }
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                    Marshal.FreeHGlobal(buffer);
            }
        }
        catch
        {

        }
        finally
        {
            if (deleteTempProbe && File.Exists(probeFilePath))
            {
                try { File.Delete(probeFilePath); } catch { }
            }
        }

        return results;
    }

    public static Dictionary<int, (int ParentPid, string ExeName)> SnapshotProcessParents()
    {
        var result = new Dictionary<int, (int, string)>();
        IntPtr snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == IntPtr.Zero || snapshot == INVALID_HANDLE_VALUE)
            return result;

        try
        {
            var entry = new PROCESSENTRY32W
            {
                dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>()
            };

            if (!Process32FirstW(snapshot, ref entry))
                return result;

            do
            {
                result[(int)entry.th32ProcessID] = ((int)entry.th32ParentProcessID, entry.szExeFile ?? string.Empty);
            }
            while (Process32NextW(snapshot, ref entry));
        }
        finally
        {
            CloseHandle(snapshot);
        }

        return result;
    }

    public static bool TrySuspendProcess(int pid, out string error)
    {
        error = string.Empty;
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            error = "Kritik veya kendi süreci durdurulamaz.";
            return false;
        }

        IntPtr handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (handle == IntPtr.Zero)
        {
            error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
            return false;
        }

        try
        {
            int status = NtSuspendProcess(handle);
            if (status != 0)
            {
                error = $"NtSuspendProcess NTSTATUS=0x{status:X8}";
                return false;
            }
            return true;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static bool TryResumeProcess(int pid, out string error)
    {
        error = string.Empty;
        if (pid <= 4)
        {
            error = "Sistem süreci devam ettirilemez.";
            return false;
        }

        IntPtr handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (handle == IntPtr.Zero)
        {
            error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
            return false;
        }

        try
        {
            int status = NtResumeProcess(handle);
            if (status != 0)
            {
                error = $"NtResumeProcess NTSTATUS=0x{status:X8}";
                return false;
            }
            return true;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static bool TryTerminateProcess(int pid, out string error)
    {
        error = string.Empty;
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            error = "Kritik veya kendi süreci sonlandırılamaz.";
            return false;
        }

        IntPtr handle = OpenProcess(PROCESS_TERMINATE, false, pid);
        if (handle == IntPtr.Zero)
        {
            int lastErr = Marshal.GetLastWin32Error();
            error = new Win32Exception(lastErr).Message;
            return false;
        }

        try
        {
            if (!TerminateProcess(handle, 1))
            {
                error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
                return false;
            }
            return true;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static (SignatureTrust Trust, string SignerSubject) VerifyAuthenticodeSignature(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return (SignatureTrust.Unknown, string.Empty);

        const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);

        try
        {
            int embeddedResult = RunWinVerifyTrustOnFile(filePath, useSaferFlag: true);
            if (embeddedResult == 0)
            {
                return ClassifyTrustedSubject(TryReadSignerSubject(filePath));
            }

            if (embeddedResult == TRUST_E_NOSIGNATURE)
            {
                var catalogResult = TryVerifyCatalogSignature(filePath);
                if (catalogResult.HasValue)
                    return catalogResult.Value;

                return (SignatureTrust.Unsigned, string.Empty);
            }

            return (SignatureTrust.InvalidOrTampered, TryReadSignerSubject(filePath));
        }
        catch
        {
            return (SignatureTrust.Unknown, string.Empty);
        }
    }

    private static int RunWinVerifyTrustOnFile(string filePath, bool useSaferFlag)
    {
        IntPtr filePathPtr = IntPtr.Zero;
        IntPtr fileInfoPtr = IntPtr.Zero;

        try
        {
            filePathPtr = Marshal.StringToCoTaskMemUni(filePath);
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = filePathPtr,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = useSaferFlag ? WTD_SAFER_FLAG : 0u
            };

            int result = WinVerifyTrust(IntPtr.Zero, WintrustActionGenericVerifyV2, ref trustData);

            trustData.dwStateAction = WTD_STATEACTION_CLOSE;
            _ = WinVerifyTrust(IntPtr.Zero, WintrustActionGenericVerifyV2, ref trustData);

            return result;
        }
        finally
        {
            if (fileInfoPtr != IntPtr.Zero)
                Marshal.FreeCoTaskMem(fileInfoPtr);
            if (filePathPtr != IntPtr.Zero)
                Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    private static (SignatureTrust Trust, string SignerSubject)? TryVerifyCatalogSignature(string filePath)
    {
        foreach (string hashAlg in new[] { "SHA256", "SHA1" })
        {
            if (!CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, IntPtr.Zero, hashAlg, IntPtr.Zero, 0))
                continue;

            try
            {
                using var fileHandle = File.OpenHandle(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                uint hashSize = 0;
                _ = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fileHandle.DangerousGetHandle(), ref hashSize, null, 0);
                if (hashSize == 0)
                    continue;

                byte[] hash = new byte[hashSize];
                if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fileHandle.DangerousGetHandle(), ref hashSize, hash, 0))
                    continue;

                IntPtr prevCat = IntPtr.Zero;
                IntPtr hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashSize, 0, ref prevCat);
                (SignatureTrust Trust, string SignerSubject)? invalidMatch = null;

                while (hCatInfo != IntPtr.Zero)
                {
                    var catInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFile = string.Empty };
                    if (CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) && !string.IsNullOrWhiteSpace(catInfo.wszCatalogFile))
                    {

                        int catTrust = RunWinVerifyTrustOnFile(catInfo.wszCatalogFile, useSaferFlag: false);
                        if (catTrust == 0)
                        {
                            _ = CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                            return ClassifyTrustedSubject(TryReadSignerSubject(catInfo.wszCatalogFile));
                        }

                        invalidMatch ??= (SignatureTrust.InvalidOrTampered, TryReadSignerSubject(catInfo.wszCatalogFile));
                    }

                    IntPtr nextCat = hCatInfo;
                    hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashSize, 0, ref nextCat);
                }

                if (invalidMatch.HasValue)
                    return invalidMatch;
            }
            catch
            {

            }
            finally
            {
                _ = CryptCATAdminReleaseContext(hCatAdmin, 0);
            }
        }

        return null;
    }

    private static (SignatureTrust Trust, string SignerSubject) ClassifyTrustedSubject(string subject)
    {
        bool isMicrosoft = subject.Contains("CN=Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            || subject.Contains("CN=Microsoft Windows", StringComparison.OrdinalIgnoreCase);

        return (isMicrosoft ? SignatureTrust.TrustedMicrosoft : SignatureTrust.TrustedThirdParty, subject);
    }

    private static string TryReadSignerSubject(string filePath)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
#pragma warning restore SYSLIB0057
            return cert.Subject ?? string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }
}
