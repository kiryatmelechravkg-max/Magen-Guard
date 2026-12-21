using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// The guard protects the A2 result, so the guard itself is measured: it must report a hardlink whose other name is outside
// the tree, stay silent about links that stay inside, and not wander through junctions.
public class HardlinkGuardTests
{
    private static void Link(string kind, string link, string target)
    {
        string[] args = kind == "junction"
            ? ["/c", "mklink", "/J", link, target]
            : ["/c", "mklink", "/H", link, target];
        var r = Tool.Run("cmd.exe", args);
        Assert.True(r.ExitCode == 0, $"mklink {kind} failed: {r.Output}");
    }

    [WindowsFact]
    public void A_hardlink_to_a_file_outside_the_tree_is_reported_with_both_names()
    {
        using var ws = new TestWorkspace();
        var tree = ws.CreateDir("tree");
        var outside = ws.CreateDir("outside");
        var secret = Path.Combine(outside, "secret.txt");
        File.WriteAllText(secret, "s");
        File.WriteAllText(Path.Combine(tree, "plain.txt"), "p");
        Link("hardlink", Path.Combine(tree, "shared.txt"), secret);

        var findings = HardlinkGuard.FindExposures(tree);

        var f = Assert.Single(findings);
        Assert.Contains("shared.txt", f);
        Assert.Contains("secret.txt", f);
        Assert.Contains("outside the granted tree", f);
    }

    [WindowsFact]
    public void Hardlinks_that_stay_inside_the_tree_are_not_exposures()
    {
        using var ws = new TestWorkspace();
        var tree = ws.CreateDir("tree");
        var sub = ws.CreateDir(@"tree\sub");
        var original = Path.Combine(tree, "a.txt");
        File.WriteAllText(original, "a");
        Link("hardlink", Path.Combine(sub, "b.txt"), original);

        Assert.Empty(HardlinkGuard.FindExposures(tree));
    }

    [WindowsFact]
    public void Junctions_are_not_entered()
    {
        using var ws = new TestWorkspace();
        var tree = ws.CreateDir("tree");
        var other = ws.CreateDir("other");
        var x = Path.Combine(other, "x.txt");
        File.WriteAllText(x, "x");
        Link("hardlink", Path.Combine(other, "y.txt"), x); // shared names, but outside the tree and behind a junction
        Link("junction", Path.Combine(tree, "j"), other);

        Assert.Empty(HardlinkGuard.FindExposures(tree));
    }

    [WindowsFact]
    public void Apply_refuses_before_touching_any_acl_when_an_exposure_exists()
    {
        using var ws = new TestWorkspace();
        var tree = ws.CreateDir("tree");
        var outside = ws.CreateDir("outside");
        var secret = Path.Combine(outside, "secret.txt");
        File.WriteAllText(secret, "s");
        Link("hardlink", Path.Combine(tree, "shared.txt"), secret);

        var sid = new System.Security.Principal.SecurityIdentifier("S-1-15-2-1"); // ALL APPLICATION PACKAGES, any valid SID works
        var before = new FileInfo(secret).GetAccessControl().GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);

        Assert.Throws<AclExposureException>(() => AclGrant.Apply(tree, sid, Rights.Read));

        var after = new FileInfo(secret).GetAccessControl().GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);
        Assert.Equal(before, after);
    }
}
