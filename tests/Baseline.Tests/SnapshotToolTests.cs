using Xunit;

namespace MagenGuard.Baseline.Tests;

// Later phases prove "removal restored the original state" by comparing snapshots. These tests prove the
// comparison itself: identical state gives no diff, a real change is detected, and reverting it gives no diff.
// If one of them fails on first run, the snapshot is too noisy or too coarse and must be fixed before Phase 1.
public class SnapshotToolTests
{
    private static ToolResult Snapshot(string outDir, string aclPath, bool withWfp)
    {
        var args = new List<string> { "-OutDir", outDir, "-AclPaths", aclPath, "-SkipAppContainer" };
        if (!withWfp) args.Add("-SkipWfp");
        return Tool.PowerShell("snapshot.ps1", args.ToArray());
    }

    private static ToolResult Compare(string before, string after) =>
        Tool.PowerShell("compare-snapshots.ps1", "-Before", before, "-After", after);

    [WindowsFact]
    public void Acl_snapshots_of_an_unchanged_folder_are_identical()
    {
        using var ws = new TestWorkspace();
        var data = ws.CreateDir("data");
        File.WriteAllText(Path.Combine(data, "f.txt"), "x");

        var s1 = Snapshot(ws.At(@"snaps\1"), data, withWfp: false);
        var s2 = Snapshot(ws.At(@"snaps\2"), data, withWfp: false);
        Assert.True(s1.ExitCode == 0, s1.Output);
        Assert.True(s2.ExitCode == 0, s2.Output);

        var cmp = Compare(ws.At(@"snaps\1"), ws.At(@"snaps\2"));
        Assert.True(cmp.ExitCode == 0, cmp.Output);
    }

    [WindowsFact]
    public void Acl_compare_detects_a_permission_change_and_reports_identical_after_it_is_reverted()
    {
        using var ws = new TestWorkspace();
        var data = ws.CreateDir("data");
        File.WriteAllText(Path.Combine(data, "f.txt"), "x");
        const string usersGroup = "*S-1-5-32-545"; // BUILTIN\Users

        Assert.Equal(0, Snapshot(ws.At(@"snaps\a"), data, withWfp: false).ExitCode);

        var grant = Tool.Run("icacls.exe", data, "/grant", usersGroup + ":(R)");
        Assert.True(grant.ExitCode == 0, grant.Output);
        Assert.Equal(0, Snapshot(ws.At(@"snaps\b"), data, withWfp: false).ExitCode);

        var changed = Compare(ws.At(@"snaps\a"), ws.At(@"snaps\b"));
        Assert.Equal(1, changed.ExitCode);
        Assert.Contains("[acl]", changed.Output);

        var remove = Tool.Run("icacls.exe", data, "/remove", usersGroup);
        Assert.True(remove.ExitCode == 0, remove.Output);
        Assert.Equal(0, Snapshot(ws.At(@"snaps\c"), data, withWfp: false).ExitCode);

        var reverted = Compare(ws.At(@"snaps\a"), ws.At(@"snaps\c"));
        Assert.True(reverted.ExitCode == 0, "ACL state did not return to the original after revert:\n" + reverted.Output);
    }

    [AdminWindowsFact]
    public void Wfp_snapshots_taken_back_to_back_are_identical()
    {
        using var ws = new TestWorkspace();
        var data = ws.CreateDir("data");

        var s1 = Snapshot(ws.At(@"snaps\1"), data, withWfp: true);
        var s2 = Snapshot(ws.At(@"snaps\2"), data, withWfp: true);
        Assert.True(s1.ExitCode == 0, s1.Output);
        Assert.True(s2.ExitCode == 0, s2.Output);

        var cmp = Compare(ws.At(@"snaps\1"), ws.At(@"snaps\2"));
        Assert.True(cmp.ExitCode == 0,
            "WFP snapshots differ without any change. The normalization needs work or the machine is too noisy:\n" + cmp.Output);
    }
}
