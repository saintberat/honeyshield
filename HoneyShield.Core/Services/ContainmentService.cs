using System.Diagnostics;
using HoneyShield.Core.Models;
using HoneyShield.Core.Native;

namespace HoneyShield.Core.Services;

public sealed class ContainmentService
{
    internal sealed record ProcessTreeNode(
        int Pid,
        int ParentPid,
        string ProcessName,
        string ImagePath,
        DateTime? CreationTimeUtc,
        bool HasExited = false);

    private readonly Func<IReadOnlyDictionary<int, ProcessTreeNode>> _snapshotProvider;
    private readonly Func<int, (bool Success, string Message)> _suspendFunc;
    private readonly Func<int, (bool Success, string Message)> _resumeFunc;
    private readonly Func<int, (bool Success, string Message)> _terminateFunc;
    private readonly Action<int> _waitForExitFunc;
    private readonly int _selfPid;

    public ContainmentService(ProcessInspector? inspector = null)
        : this(
            () => BuildLiveProcessSnapshot(inspector),
            static pid =>
            {
                bool ok = Win32ProcessNative.TrySuspendProcess(pid, out string err);
                return (ok, err);
            },
            static pid =>
            {
                bool ok = Win32ProcessNative.TryResumeProcess(pid, out string err);
                return (ok, err);
            },
            static pid =>
            {
                bool ok = Win32ProcessNative.TryTerminateProcess(pid, out string err);
                return (ok, err);
            },
            Environment.ProcessId,
            WaitForProcessExit)
    {
    }

    internal ContainmentService(
        Func<IReadOnlyDictionary<int, ProcessTreeNode>> snapshotProvider,
        Func<int, (bool Success, string Message)> suspendFunc,
        Func<int, (bool Success, string Message)> resumeFunc,
        Func<int, (bool Success, string Message)> terminateFunc,
        int selfPid,
        Action<int>? waitForExitFunc = null)
    {
        _snapshotProvider = snapshotProvider;
        _suspendFunc = suspendFunc;
        _resumeFunc = resumeFunc;
        _terminateFunc = terminateFunc;
        _selfPid = selfPid;
        _waitForExitFunc = waitForExitFunc ?? (_ => { });
    }

    public bool SuspendProcess(ProcessContext process, out string message) =>
        SuspendProcessTree(process, out _, out message);

    public bool SuspendProcessTree(
        ProcessContext process,
        out IReadOnlyList<int> suspendedPids,
        out string message,
        int? alreadySuspendedPid = null)
    {
        int rootPid = process.EffectivePid;
        if (!CanContain(process, out string guardReason))
        {
            suspendedPids = [];
            message = guardReason;
            return false;
        }

        var alreadySuspended = new HashSet<int>();
        var suspendedOrder = new List<int>();
        string lastError = string.Empty;

        if (alreadySuspendedPid is int prePid && prePid > 4 && prePid != _selfPid)
        {
            alreadySuspended.Add(prePid);
            suspendedOrder.Add(prePid);
        }

        const int maxPasses = 3;
        for (int pass = 0; pass < maxPasses; pass++)
        {
            var snapshot = _snapshotProvider();
            var tree = BuildDescendantTreeBfs(rootPid, snapshot);
            int newlySuspended = 0;

            foreach (var node in tree)
            {
                if (node.HasExited || node.Pid <= 4 || node.Pid == _selfPid)
                    continue;

                if (alreadySuspended.Contains(node.Pid))
                    continue;

                if (ProcessInspector.IsProtectedSystemBinary(node.Pid, node.ProcessName, node.ImagePath))
                    continue;

                var (ok, err) = _suspendFunc(node.Pid);
                if (ok)
                {
                    alreadySuspended.Add(node.Pid);
                    suspendedOrder.Add(node.Pid);
                    newlySuspended++;
                }
                else
                {
                    lastError = err;
                }
            }

            if (newlySuspended == 0)
                break;
        }

        suspendedPids = suspendedOrder;
        if (suspendedOrder.Count > 0)
        {
            message = suspendedOrder.Count == 1
                ? $"Süreç donduruldu (PID {suspendedOrder[0]})."
                : $"Süreç ağacı donduruldu ({suspendedOrder.Count} süreç: {string.Join(", ", suspendedOrder)}).";
            return true;
        }

        message = $"Süreç dondurulamadı (PID {rootPid}): {lastError}";
        return false;
    }

    public bool ResumeProcess(int pid, out string message)
    {
        if (pid <= 4 || pid == _selfPid)
        {
            message = "Sistem süreci devam ettirilemez.";
            return false;
        }

        var (ok, err) = _resumeFunc(pid);
        if (ok)
        {
            message = $"Süreç devam ettirildi (PID {pid}).";
            return true;
        }

        message = $"Süreç devam ettirilemedi (PID {pid}): {err}";
        return false;
    }

    public bool ResumeProcessTree(IReadOnlyList<int> pids, out string message)
    {
        if (pids.Count == 0)
        {
            message = "Devam ettirilecek dondurulmuş süreç yok.";
            return true;
        }

        var resumed = new HashSet<int>();
        var resumedList = new List<int>();
        string lastError = string.Empty;

        for (int i = pids.Count - 1; i >= 0; i--)
        {
            int pid = pids[i];
            if (pid <= 4 || pid == _selfPid || !resumed.Add(pid))
                continue;

            var (ok, err) = _resumeFunc(pid);
            if (ok)
                resumedList.Add(pid);
            else
                lastError = err;
        }

        if (resumedList.Count > 0)
        {
            message = resumedList.Count == 1
                ? $"Süreç devam ettirildi (PID {resumedList[0]})."
                : $"Süreç ağacı devam ettirildi ({resumedList.Count} süreç).";
            return true;
        }

        message = $"Süreçler devam ettirilemedi: {lastError}";
        return false;
    }

    public bool TerminateProcess(ProcessContext process, out string message) =>
        TerminateProcessTree(process, null, out message);

    public bool TerminateProcessTree(
        ProcessContext process,
        IReadOnlyList<int>? extraKnownPids,
        out string message)
    {
        int rootPid = process.EffectivePid;
        if (!CanContain(process, out string guardReason))
        {
            message = guardReason;
            return false;
        }

        var snapshot = _snapshotProvider();
        var bfsTree = BuildDescendantTreeBfs(rootPid, snapshot);
        var seenPids = new HashSet<int>(bfsTree.Select(n => n.Pid));

        var terminationOrder = new List<ProcessTreeNode>(bfsTree);
        if (extraKnownPids is not null)
        {
            foreach (int extraPid in extraKnownPids)
            {
                if (extraPid <= 4 || extraPid == _selfPid || !seenPids.Add(extraPid))
                    continue;

                if (snapshot.TryGetValue(extraPid, out var extraNode))
                {
                    if (!ProcessInspector.IsProtectedSystemBinary(extraNode.Pid, extraNode.ProcessName, extraNode.ImagePath))
                        terminationOrder.Add(extraNode);
                }
                else
                {
                    terminationOrder.Add(new ProcessTreeNode(extraPid, rootPid, string.Empty, string.Empty, null, false));
                }
            }
        }

        terminationOrder.Reverse();

        var terminatedPids = new List<int>();
        string lastError = string.Empty;

        foreach (var node in terminationOrder)
        {
            if (node.HasExited || node.Pid <= 4 || node.Pid == _selfPid)
                continue;

            if (ProcessInspector.IsProtectedSystemBinary(node.Pid, node.ProcessName, node.ImagePath))
                continue;

            var (ok, err) = _terminateFunc(node.Pid);
            if (ok)
            {
                _waitForExitFunc(node.Pid);
                terminatedPids.Add(node.Pid);
            }
            else
            {
                lastError = err;
            }
        }

        if (terminatedPids.Count > 0)
        {
            message = terminatedPids.Count == 1
                ? $"Süreç sonlandırıldı (PID {terminatedPids[0]})."
                : $"Süreç ağacı sonlandırıldı ({terminatedPids.Count} süreç: {string.Join(", ", terminatedPids)}).";
            return true;
        }

        message = $"Süreç sonlandırılamadı (PID {rootPid}): {lastError}";
        return false;
    }

    internal List<ProcessTreeNode> BuildDescendantTreeBfs(int rootPid, IReadOnlyDictionary<int, ProcessTreeNode> nodes)
    {
        var result = new List<ProcessTreeNode>();
        if (rootPid <= 4 || rootPid == _selfPid)
            return result;

        var childrenByParent = new Dictionary<int, List<ProcessTreeNode>>();
        foreach (var node in nodes.Values)
        {
            if (node.ParentPid <= 0)
                continue;

            if (!childrenByParent.TryGetValue(node.ParentPid, out var children))
            {
                children = [];
                childrenByParent[node.ParentPid] = children;
            }
            children.Add(node);
        }

        foreach (var list in childrenByParent.Values)
        {
            list.Sort((a, b) => a.Pid.CompareTo(b.Pid));
        }

        var rootNode = nodes.TryGetValue(rootPid, out var existingRoot)
            ? existingRoot
            : new ProcessTreeNode(rootPid, 0, string.Empty, string.Empty, null, false);

        if (ProcessInspector.IsProtectedSystemBinary(rootNode.Pid, rootNode.ProcessName, rootNode.ImagePath))
            return result;

        var visited = new HashSet<int> { rootPid };
        var queue = new Queue<(ProcessTreeNode Node, DateTime? EffectiveCreationTimeUtc)>();
        queue.Enqueue((rootNode, rootNode.CreationTimeUtc));
        result.Add(rootNode);

        while (queue.Count > 0)
        {
            var (parent, effectiveCreationTime) = queue.Dequeue();
            if (!childrenByParent.TryGetValue(parent.Pid, out var children))
                continue;

            DateTime? parentRefTime = parent.CreationTimeUtc ?? effectiveCreationTime;

            foreach (var child in children)
            {
                if (child.Pid <= 4 || child.Pid == _selfPid)
                    continue;

                if (!visited.Add(child.Pid))
                    continue;

                if (parentRefTime.HasValue
                    && child.CreationTimeUtc.HasValue
                    && child.CreationTimeUtc.Value < parentRefTime.Value)
                {
                    continue;
                }

                if (ProcessInspector.IsProtectedSystemBinary(child.Pid, child.ProcessName, child.ImagePath))
                    continue;

                result.Add(child);
                queue.Enqueue((child, child.CreationTimeUtc ?? parentRefTime));
            }
        }

        return result;
    }

    public static bool CanContain(ProcessContext process, out string guardReason)
    {
        int pid = process.EffectivePid;
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            guardReason = "Çekirdek veya HoneyShield kendi süreci üzerinde işlem engellendi.";
            return false;
        }

        if (process.IsProtectedSystemProcess)
        {
            guardReason = $"Korunan sistem süreci ({process.EffectiveProcessName}) güvenlik nedeniyle sonlandırılamaz.";
            return false;
        }

        guardReason = string.Empty;
        return true;
    }

    private static IReadOnlyDictionary<int, ProcessTreeNode> BuildLiveProcessSnapshot(ProcessInspector? inspector)
    {
        var result = new Dictionary<int, ProcessTreeNode>();
        var tracked = inspector?.GetTrackedProcessesSnapshot();
        var liveParents = Win32ProcessNative.SnapshotProcessParents();

        foreach (var (pid, (parentPid, exeName)) in liveParents)
        {
            ProcessInspector.TrackedProcessInfo? info = null;
            tracked?.TryGetValue(pid, out info);

            string procName = !string.IsNullOrWhiteSpace(info?.ProcessName) ? info.ProcessName : exeName;
            string imagePath = !string.IsNullOrWhiteSpace(info?.ImagePath)
                ? info.ImagePath
                : (Win32ProcessNative.TryGetProcessImagePath(pid) ?? string.Empty);

            DateTime? creationTime = Win32ProcessNative.TryGetProcessCreationTimeUtc(pid, out DateTime ct) ? ct : null;

            result[pid] = new ProcessTreeNode(
                Pid: pid,
                ParentPid: parentPid > 0 ? parentPid : (info?.ParentPid ?? 0),
                ProcessName: procName,
                ImagePath: imagePath,
                CreationTimeUtc: creationTime,
                HasExited: false);
        }

        if (tracked is not null)
        {
            foreach (var (pid, info) in tracked)
            {
                if (result.ContainsKey(pid))
                    continue;

                result[pid] = new ProcessTreeNode(
                    Pid: pid,
                    ParentPid: info.ParentPid,
                    ProcessName: info.ProcessName,
                    ImagePath: info.ImagePath,
                    CreationTimeUtc: null,
                    HasExited: info.HasExited);
            }
        }

        return result;
    }

    private static void WaitForProcessExit(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            p.WaitForExit(500);
        }
        catch
        {

        }
    }
}
