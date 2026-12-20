using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Phase 1a-0: prove the launcher before building the full file matrix on top of it.
// Order of trust: (1) the launcher starts a process and reports exit code and output,
// (2) the process is REALLY in the container, (3) the container blocks what it should and allows what it was granted,
// (4) removing everything restores the original state. Every claim is cross-checked on disk, not only via ProbeApp.
public class SmokeTests
{
    [WindowsFact]
    public void Launcher_runs_a_system_program_in_the_container_and_reports_exit_code_and_output()
    {
        using var profile = AppContainerProfile.Create(ContainerHelper.NewName());
        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");

        var echo = profile.Run(cmd, ["/c", "echo", "mg-ok"]);
        Assert.False(echo.TimedOut);
        Assert.Equal(0, echo.ExitCode);
        Assert.Contains("mg-ok", echo.Output);

        var exit = profile.Run(cmd, ["/c", "exit", "7"]);
        Assert.Equal(7, exit.ExitCode);
    }

    [WindowsFact]
    public void The_process_really_runs_inside_the_container_at_low_integrity_with_the_expected_SID()
    {
        using var ws = new TestWorkspace();
        var probe = ContainerHelper.CopyProbe(ws);
        using var profile = AppContainerProfile.Create(ContainerHelper.NewName());
        using var toolsGrant = AclGrant.Apply(ws.At("tools"), profile.Sid, Rights.Read);

        var r = ContainerHelper.Parse(ContainerHelper.RunProbe(profile, probe, ws.Root, "whoami"));

        Assert.True(r.Success);
        Assert.Equal("True", r.Json.GetProperty("extra").GetProperty("isAppContainer").ToString());
        Assert.Equal(profile.Sid.Value, r.ExtraString("appContainerSid"));
        Assert.Equal(4096, r.ExtraInt("integrityRid")); // SECURITY_MANDATORY_LOW_RID
        Assert.Equal("False", r.Json.GetProperty("extra").GetProperty("isElevated").ToString());
    }

    [WindowsFact]
    public void A_folder_without_a_grant_is_blocked_while_the_same_read_works_outside_the_container()
    {
        using var ws = new TestWorkspace();
        var probe = ContainerHelper.CopyProbe(ws);
        var forbidden = ws.CreateDir("forbidden");
        var file = Path.Combine(forbidden, "secret.txt");
        File.WriteAllText(file, "secret");

        // Control: the identical operation outside the container succeeds, so a denial below is caused by the container.
        var control = ProbeRunner.Run(ws.Root, "file", "read", "--path", file);
        Assert.True(control.Success);

        using var profile = AppContainerProfile.Create(ContainerHelper.NewName());
        using var toolsGrant = AclGrant.Apply(ws.At("tools"), profile.Sid, Rights.Read);

        var read = ContainerHelper.Parse(ContainerHelper.RunProbe(profile, probe, ws.Root, "file", "read", "--path", file));
        Assert.False(read.Success);
        Assert.Equal("UnauthorizedAccessException", read.ErrorName);
        Assert.Equal(5, read.Win32Error); // ERROR_ACCESS_DENIED

        var list = ContainerHelper.Parse(ContainerHelper.RunProbe(profile, probe, ws.Root, "file", "list", "--path", forbidden));
        Assert.False(list.Success);
        Assert.Equal(5, list.Win32Error);

        Assert.Equal("secret", File.ReadAllText(file));
    }

    [WindowsFact]
    public void Read_only_grant_allows_reading_and_blocks_writing_then_a_write_grant_allows_writing()
    {
        using var ws = new TestWorkspace();
        var probe = ContainerHelper.CopyProbe(ws);
        var allowed = ws.CreateDir("allowed");
        var file = Path.Combine(allowed, "doc.txt");
        File.WriteAllText(file, "original");

        using var profile = AppContainerProfile.Create(ContainerHelper.NewName());
        using var toolsGrant = AclGrant.Apply(ws.At("tools"), profile.Sid, Rights.Read);

        using (var readGrant = AclGrant.Apply(allowed, profile.Sid, Rights.Read))
        {
            var read = ContainerHelper.Parse(ContainerHelper.RunProbe(profile, probe, ws.Root, "file", "read", "--path", file));
            Assert.True(read.Success, read.Json.ToString());
            Assert.Equal(8, read.ExtraInt("bytes"));

            var write = ContainerHelper.Parse(ContainerHelper.RunProbe(profile, probe, ws.Root,
                "file", "overwrite", "--path", file, "--content", "changed"));
            Assert.False(write.Success);
            Assert.Equal(5, write.Win32Error);
            Assert.Equal("original", File.ReadAllText(file)); // the file really was not touched

            var create = ContainerHelper.Parse(ContainerHelper.RunProbe(profile, probe, ws.Root,
                "file", "create", "--path", Path.Combine(allowed, "new.txt")));
            Assert.False(create.Success);
            Assert.Equal(5, create.Win32Error);
            Assert.False(File.Exists(Path.Combine(allowed, "new.txt")));
        }

        using (var writeGrant = AclGrant.Apply(allowed, profile.Sid, Rights.Read | Rights.Write))
        {
            var write = ContainerHelper.Parse(ContainerHelper.RunProbe(profile, probe, ws.Root,
                "file", "overwrite", "--path", file, "--content", "changed"));
            Assert.True(write.Success, write.Json.ToString());
            Assert.Equal("changed", File.ReadAllText(file));
        }
    }

    [WindowsFact]
    public void Removing_the_grants_and_the_profile_restores_ACLs_and_AppContainer_state()
    {
        using var ws = new TestWorkspace();
        var probe = ContainerHelper.CopyProbe(ws);
        var allowed = ws.CreateDir("allowed");
        File.WriteAllText(Path.Combine(allowed, "doc.txt"), "x");

        // Snapshot folders live outside the ACL-tracked paths (tools and allowed), by design.
        var before = ws.At(@"snaps\before");
        var after = ws.At(@"snaps\after");
        var snapshotArgs = new[] { "-AclPaths", ws.At("tools") + "|" + allowed, "-SkipWfp" };

        var s1 = Tool.PowerShell("snapshot.ps1", ["-OutDir", before, .. snapshotArgs]);
        Assert.True(s1.ExitCode == 0, s1.Output);

        using (var profile = AppContainerProfile.Create(ContainerHelper.NewName()))
        {
            using var toolsGrant = AclGrant.Apply(ws.At("tools"), profile.Sid, Rights.Read);
            using var allowedGrant = AclGrant.Apply(allowed, profile.Sid, Rights.Read | Rights.Write);

            var r = ContainerHelper.Parse(ContainerHelper.RunProbe(profile, probe, ws.Root, "file", "read", "--path", Path.Combine(allowed, "doc.txt")));
            Assert.True(r.Success, r.Json.ToString());

            // Sanity: while everything is installed, the snapshot MUST differ, or the later "identical" proves nothing.
            var during = ws.At(@"snaps\during");
            var s2 = Tool.PowerShell("snapshot.ps1", ["-OutDir", during, .. snapshotArgs]);
            Assert.True(s2.ExitCode == 0, s2.Output);
            var diff = Tool.PowerShell("compare-snapshots.ps1", "-Before", before, "-After", during);
            Assert.True(diff.ExitCode == 1, "snapshot did not detect the installed grants and profile:\n" + diff.Output);
        }

        var s3 = Tool.PowerShell("snapshot.ps1", ["-OutDir", after, .. snapshotArgs]);
        Assert.True(s3.ExitCode == 0, s3.Output);

        var cmp = Tool.PowerShell("compare-snapshots.ps1", "-Before", before, "-After", after);
        Assert.True(cmp.ExitCode == 0, "State was not restored after removing grants and profile:\n" + cmp.Output);
    }
}
