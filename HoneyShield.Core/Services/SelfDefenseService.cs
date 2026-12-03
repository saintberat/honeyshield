using System.Security.AccessControl;
using System.Security.Principal;
using HoneyShield.Core.Models;

namespace HoneyShield.Core.Services;

public sealed class SelfDefenseService
{
    private const string MigrationMarkerName = ".migration-v1.done";

    public static string GetDefaultDataDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HoneyShield");

    public static string GetLegacyDataDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HoneyShield");

    public bool MigrateFromLegacyIfNeeded(string targetDataDir) =>
        MigrateFromLegacy(GetLegacyDataDirectory(), targetDataDir);

    internal bool MigrateFromLegacy(string legacyDir, string targetDataDir)
    {
        if (string.IsNullOrWhiteSpace(legacyDir) || string.IsNullOrWhiteSpace(targetDataDir))
            return false;

        if (DevicePathMapper.ArePathsEqual(legacyDir, targetDataDir))
            return false;

        string markerPath = Path.Combine(targetDataDir, MigrationMarkerName);
        if (File.Exists(markerPath) || !Directory.Exists(legacyDir))
            return false;

        try
        {
            Directory.CreateDirectory(targetDataDir);

            CopyIfMissing(
                Path.Combine(legacyDir, "settings.json"),
                Path.Combine(targetDataDir, "settings.json"));
            CopyIfMissing(
                Path.Combine(legacyDir, "honeypots.json"),
                Path.Combine(targetDataDir, "honeypots.json"));

            CopyDirectoryContentsIfMissing(
                Path.Combine(legacyDir, "Quarantine"),
                Path.Combine(targetDataDir, "Quarantine"));
            CopyDirectoryContentsIfMissing(
                Path.Combine(legacyDir, "Logs"),
                Path.Combine(targetDataDir, "Logs"));

            File.WriteAllText(markerPath, DateTime.UtcNow.ToString("O"));
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    public bool ApplyDataDirectoryAcls(string dataDir)
    {
        try
        {
            Directory.CreateDirectory(dataDir);
            string logsDir = Path.Combine(dataDir, "Logs");
            string quarantineDir = Path.Combine(dataDir, "Quarantine");
            Directory.CreateDirectory(logsDir);
            Directory.CreateDirectory(quarantineDir);

            ApplyAdminWriteUsersReadOnlyAcl(dataDir, includeSubdirectoriesAndFiles: true);
            ApplyAdminWriteUsersReadOnlyAcl(logsDir, includeSubdirectoriesAndFiles: true);
            ApplyAdminOnlyAcl(quarantineDir, includeFiles: true);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    public SelfDefenseStatus EvaluateStatus(string dataDir, bool isElevated)
    {
        bool isReadOnlyFallback = ProbeIsDirectoryReadOnly(dataDir);
        bool isProtectedByAcl = InspectHasProtectedAcl(dataDir);

        string summary;
        if (isReadOnlyFallback)
        {
            summary = "Salt Okunur Mod: Veri klasörü Yönetici ACL ile kilitli; standart kullanıcı değişiklikleri engellendi (ayarlar salt okunur).";
        }
        else if (isProtectedByAcl)
        {
            summary = isElevated
                ? "Aktif (Admin-Only ACL): Yapılandırma ve Karantina kasası NTFS izinleriyle korunuyor."
                : "ACL Korumalı: Veri klasörü yönetici izinleriyle korunuyor.";
        }
        else
        {
            summary = isElevated
                ? "Standart İzinler: Özel/geçici veri klasörü kullanılıyor veya ACL uygulanmadı."
                : "Kısıtlı Öz-Savunma: Standart kullanıcı yetkisinde NTFS ACL sertleştirmesi uygulanamadı.";
        }

        return new SelfDefenseStatus(
            DataDirectory: dataDir,
            IsProtectedByAcl: isProtectedByAcl,
            IsReadOnlyFallback: isReadOnlyFallback,
            Summary: summary);
    }

    internal static bool ProbeIsDirectoryReadOnly(string dataDir)
    {
        if (!Directory.Exists(dataDir))
        {
            try
            {
                Directory.CreateDirectory(dataDir);
            }
            catch (UnauthorizedAccessException)
            {
                return true;
            }
            catch
            {
                return false;
            }
        }

        string probePath = Path.Combine(dataDir, $".hs_acl_probe_{Guid.NewGuid():N}");
        try
        {
            using (File.Create(probePath, 1, FileOptions.DeleteOnClose))
            {
            }
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static bool InspectHasProtectedAcl(string dataDir)
    {
        if (!Directory.Exists(dataDir))
            return false;

        try
        {
            var dirInfo = new DirectoryInfo(dataDir);
            var security = dirInfo.GetAccessControl();
            if (!security.AreAccessRulesProtected)
                return false;

            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            bool adminsHaveFull = false;
            bool usersHaveWrite = false;

            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow)
                    continue;

                if (rule.IdentityReference.Equals(adminsSid)
                    && (rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
                {
                    adminsHaveFull = true;
                }

                if (rule.IdentityReference.Equals(usersSid)
                    && (rule.FileSystemRights & (FileSystemRights.Write | FileSystemRights.Modify | FileSystemRights.Delete | FileSystemRights.FullControl)) != 0)
                {
                    usersHaveWrite = true;
                }
            }

            return adminsHaveFull && !usersHaveWrite;
        }
        catch
        {
            return false;
        }
    }

    private static void ApplyAdminWriteUsersReadOnlyAcl(string directoryPath, bool includeSubdirectoriesAndFiles)
    {
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

        var dirInfo = new DirectoryInfo(directoryPath);
        var dirSec = new DirectorySecurity();
        dirSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        dirSec.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirSec.AddAccessRule(new FileSystemAccessRule(
            adminsSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirSec.AddAccessRule(new FileSystemAccessRule(
            usersSid,
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirInfo.SetAccessControl(dirSec);

        if (!includeSubdirectoriesAndFiles)
            return;

        foreach (string file in Directory.EnumerateFiles(directoryPath))
        {
            var fileSec = new FileSecurity();
            fileSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            fileSec.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fileSec.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fileSec.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            new FileInfo(file).SetAccessControl(fileSec);
        }
    }

    private static void ApplyAdminOnlyAcl(string directoryPath, bool includeFiles)
    {
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        var dirInfo = new DirectoryInfo(directoryPath);
        var dirSec = new DirectorySecurity();
        dirSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        dirSec.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirSec.AddAccessRule(new FileSystemAccessRule(
            adminsSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dirInfo.SetAccessControl(dirSec);

        if (!includeFiles)
            return;

        foreach (string file in Directory.EnumerateFiles(directoryPath))
        {
            var fileSec = new FileSecurity();
            fileSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            fileSec.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fileSec.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
            new FileInfo(file).SetAccessControl(fileSec);
        }
    }

    private static void CopyIfMissing(string sourceFile, string destFile)
    {
        if (!File.Exists(sourceFile) || File.Exists(destFile))
            return;

        File.Copy(sourceFile, destFile, overwrite: false);
    }

    private static void CopyDirectoryContentsIfMissing(string sourceDir, string destDir)
    {
        if (!Directory.Exists(sourceDir))
            return;

        Directory.CreateDirectory(destDir);
        foreach (string file in Directory.EnumerateFiles(sourceDir))
        {
            string target = Path.Combine(destDir, Path.GetFileName(file));
            if (!File.Exists(target))
                File.Copy(file, target, overwrite: false);
        }
    }
}
