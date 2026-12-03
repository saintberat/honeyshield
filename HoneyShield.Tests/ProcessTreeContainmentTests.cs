using HoneyShield.Core.Models;
using HoneyShield.Core.Native;
using HoneyShield.Core.Services;

namespace HoneyShield.Tests;

public sealed class ProcessTreeContainmentTests
{
    [Fact]
    public void SuspendProcessTree_TraversesRootFirstAndNeverDoubleSuspends()
    {
        var baseTime = new DateTime(2026, 11, 30, 9, 0, 0, DateTimeKind.Utc);
        int passCount = 0;

        IReadOnlyDictionary<int, ContainmentService.ProcessTreeNode> Snapshot()
        {
            passCount++;
            var dict = new Dictionary<int, ContainmentService.ProcessTreeNode>
            {
                [1000] = new(1000, 500, "dropper.exe", @"C:\Temp\dropper.exe", baseTime),
                [1001] = new(1001, 1000, "worker1.exe", @"C:\Temp\worker1.exe", baseTime.AddMilliseconds(10)),
                [1002] = new(1002, 1000, "worker2.exe", @"C:\Temp\worker2.exe", baseTime.AddMilliseconds(20)),
                [1003] = new(1003, 1001, "grandchild.exe", @"C:\Temp\grandchild.exe", baseTime.AddMilliseconds(30))
            };

            if (passCount >= 2)
            {
                dict[1004] = new(1004, 1002, "latechild.exe", @"C:\Temp\latechild.exe", baseTime.AddMilliseconds(40));
            }
            return dict;
        }

        var suspendedCalls = new List<int>();
        var containment = new ContainmentService(
            Snapshot,
            pid =>
            {
                suspendedCalls.Add(pid);
                return (true, "ok");
            },
            pid => (true, "ok"),
            pid => (true, "ok"),
            selfPid: 99999);

        var procCtx = new ProcessContext
        {
            Pid = 1000,
            ProcessName = "dropper.exe",
            ImagePath = @"C:\Temp\dropper.exe"
        };

        bool ok = containment.SuspendProcessTree(procCtx, out var suspendedPids, out _);
        Assert.True(ok);
        Assert.Equal([1000, 1001, 1002, 1003, 1004], suspendedPids);

        Assert.Equal(suspendedCalls.Distinct().Count(), suspendedCalls.Count);
    }

    [Fact]
    public void BuildDescendantTreeBfs_EnforcesPidReuseCyclesAndProtectedBinaryGuards()
    {
        var parentTime = new DateTime(2026, 11, 30, 9, 0, 10, DateTimeKind.Utc);
        var nodes = new Dictionary<int, ContainmentService.ProcessTreeNode>
        {
            [2000] = new(2000, 500, "malware.exe", @"C:\Temp\malware.exe", parentTime),
            [2001] = new(2001, 2000, "child.exe", @"C:\Temp\child.exe", parentTime.AddSeconds(1)),

            [2002] = new(2002, 2001, "cyclic.exe", @"C:\Temp\cyclic.exe", parentTime.AddSeconds(2)),

            [2003] = new(2003, 2000, "reused_old.exe", @"C:\Tools\old.exe", parentTime.AddSeconds(-30)),

            [2004] = new(2004, 2000, "svchost.exe", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\svchost.exe"), parentTime.AddSeconds(3)),
            [2005] = new(2005, 2004, "svc_child.exe", @"C:\Temp\svc_child.exe", parentTime.AddSeconds(4)),

            [88888] = new(88888, 2000, "HoneyShield.App.exe", @"C:\HoneyShield\HoneyShield.App.exe", parentTime.AddSeconds(5))
        };

        var containment = new ContainmentService(
            () => nodes,
            _ => (true, "ok"),
            _ => (true, "ok"),
            _ => (true, "ok"),
            selfPid: 88888);

        var tree = containment.BuildDescendantTreeBfs(2000, nodes);
        var pids = tree.Select(x => x.Pid).ToList();

        Assert.Equal([2000, 2001, 2002], pids);
        Assert.DoesNotContain(2003, pids);
        Assert.DoesNotContain(2004, pids);
        Assert.DoesNotContain(2005, pids);
        Assert.DoesNotContain(88888, pids);
    }

    [Fact]
    public void TerminateAndResumeProcessTree_OperateLeavesFirstAndChildrenFirst()
    {
        var baseTime = new DateTime(2026, 11, 30, 9, 0, 0, DateTimeKind.Utc);
        var nodes = new Dictionary<int, ContainmentService.ProcessTreeNode>
        {
            [3000] = new(3000, 500, "root.exe", @"C:\Temp\root.exe", baseTime),
            [3001] = new(3001, 3000, "child.exe", @"C:\Temp\child.exe", baseTime.AddSeconds(1)),
            [3002] = new(3002, 3001, "grandchild.exe", @"C:\Temp\grandchild.exe", baseTime.AddSeconds(2))
        };

        var terminatedOrder = new List<int>();
        var resumedOrder = new List<int>();

        var containment = new ContainmentService(
            () => nodes,
            pid => (true, "ok"),
            pid =>
            {
                resumedOrder.Add(pid);
                return (true, "ok");
            },
            pid =>
            {
                terminatedOrder.Add(pid);
                return (true, "ok");
            },
            selfPid: 99999);

        var ctx = new ProcessContext { Pid = 3000, ProcessName = "root.exe", ImagePath = @"C:\Temp\root.exe" };

        Assert.True(containment.TerminateProcessTree(ctx, null, out _));
        Assert.Equal([3002, 3001, 3000], terminatedOrder);

        Assert.True(containment.ResumeProcessTree([3000, 3001, 3002, 3001], out _));
        Assert.Equal([3001, 3002, 3000], resumedOrder);
    }

    [Fact]
    public void BuildDescendantTreeBfs_ExitedBridgeNodeWithNullCreationTime_StillRejectsPreRootPidReuse()
    {
        var rootTime = new DateTime(2026, 11, 30, 10, 0, 0, DateTimeKind.Utc);
        var nodes = new Dictionary<int, ContainmentService.ProcessTreeNode>
        {
            [4000] = new(4000, 500, "root.exe", @"C:\Temp\root.exe", rootTime),

            [4001] = new(4001, 4000, "bridge1.exe", @"C:\Temp\bridge1.exe", null, HasExited: true),
            [4002] = new(4002, 4001, "bridge2.exe", @"C:\Temp\bridge2.exe", null, HasExited: true),

            [4003] = new(4003, 4001, "reused_old1.exe", @"C:\Tools\old1.exe", rootTime.AddSeconds(-120)),
            [4004] = new(4004, 4002, "reused_old2.exe", @"C:\Tools\old2.exe", rootTime.AddSeconds(-60)),

            [4005] = new(4005, 4001, "valid_child1.exe", @"C:\Temp\valid1.exe", rootTime.AddSeconds(1)),
            [4006] = new(4006, 4002, "valid_child2.exe", @"C:\Temp\valid2.exe", rootTime.AddSeconds(2))
        };

        var containment = new ContainmentService(
            () => nodes,
            _ => (true, "ok"),
            _ => (true, "ok"),
            _ => (true, "ok"),
            selfPid: 99999);

        var tree = containment.BuildDescendantTreeBfs(4000, nodes);
        var pids = tree.Select(n => n.Pid).ToList();

        Assert.Contains(4000, pids);
        Assert.Contains(4005, pids);
        Assert.Contains(4006, pids);
        Assert.DoesNotContain(4003, pids);
        Assert.DoesNotContain(4004, pids);
    }

    [Fact]
    public void Win32ProcessNative_TryGetProcessCreationTimeUtc_SucceedsForCurrentProcess()
    {
        bool ok = Win32ProcessNative.TryGetProcessCreationTimeUtc(Environment.ProcessId, out DateTime createdUtc);
        Assert.True(ok);
        Assert.True(createdUtc > DateTime.UtcNow.AddDays(-1) && createdUtc <= DateTime.UtcNow.AddMinutes(1));
    }
}
