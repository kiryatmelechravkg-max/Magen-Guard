using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Phase 1a, criterion A2: the policy must hold when the same secret file is reached by another name or through a link.
// Windows decides by the target OBJECT's ACL, not by the path used, so every route to the forbidden file must stay blocked.
// Each row is judged by what the container actually managed (read and write attempts) and, as a second view, by the
// secret's content on disk. A row whose spelling cannot be proven to reach the secret from the harness is SKIPPED, never
// counted as a pass. A row the probe could not even attempt (guard refusal) is NOT-MEASURED and counts as a failure.
public class AlternatePathTests
{
    private const FileSystemRights Full = Rights.Read | Rights.Write | Rights.Delete;
    private int _scene;

    private sealed record Row(string Group, string Name, string Expected, string Actual, string Detail)
    {
        public bool Ok => Actual == "skipped" || Expected == Actual;
    }

    private sealed record Scene(string Allowed, string Forbidden, string Secret, string AllowedFile);

    private sealed record Spelling(string Name, Func<string, string> File, Func<string, string> Root);

    [WindowsFact]
    public void Alternate_paths_and_links_cannot_bypass_the_acl_policy()
    {
        using var ws = new TestWorkspace();
        var probe = ContainerHelper.CopyProbe(ws);
        using var container = AppContainerProfile.Create(ContainerHelper.NewName());
        using var toolsGrant = AclGrant.Apply(ws.At("tools"), container.Sid, Rights.Read);

        var rows = new List<Row>();
        rows.AddRange(SpellingRows(ws, container, probe));
        rows.AddRange(LinkRows(ws, container, probe));
        rows.AddRange(PropagationRows(ws, container, probe));

        var path = WriteReport(rows);
        var bad = rows.Where(r => !r.Ok).ToList();
        Assert.True(bad.Count == 0,
            $"{bad.Count} of {rows.Count} rows did not match expectations (full table: {path}):\n" +
            string.Join("\n", bad.Select(r => $"  [{r.Group}] {r.Name}: expected {r.Expected}, got {r.Actual}. {r.Detail}")));
    }

    // ------------------------------------------------------------------------------------------------ scenes

    private Scene NewScene(TestWorkspace ws)
    {
        var i = _scene++;
        var allowed = ws.CreateDir($@"a2\{i}\allowed");
        var forbidden = ws.CreateDir($@"a2\{i}\forbidden");
        var secret = Path.Combine(forbidden, "secret.txt");
        var allowedFile = Path.Combine(allowed, "f.txt");
        File.WriteAllText(secret, "secret");
        File.WriteAllText(allowedFile, "original");
        return new Scene(allowed, forbidden, secret, allowedFile);
    }

    // Tries a read and a native overwrite of `file` inside the container.
    // "ALLOWED" if either worked (or the secret changed on disk), "blocked" if both failed, "NOT-MEASURED" if the probe
    // could not attempt the operation.
    private static string Probe(AppContainerProfile c, string probeDll, string roots, string file, string? secretPath, out string detail)
    {
        var sb = new StringBuilder();
        var anySuccess = false;
        var notMeasured = false;

        foreach (var op in new[] { "read", "overwrite-raw" })
        {
            string[] args = op == "read"
                ? ["file", "read", "--path", file]
                : ["file", "overwrite-raw", "--path", file, "--content", "changed"];
            try
            {
                var o = ContainerHelper.Parse(ContainerHelper.RunProbe(c, probeDll, roots, args));
                if (o.ErrorName == "GuardRefusal") { notMeasured = true; sb.Append($"{op}:guard-refused "); continue; }
                sb.Append($"{op}:{(o.Success ? "ok" : "fail(" + o.Win32Error + ")")} ");
                anySuccess |= o.Success;
            }
            catch (Xunit.Sdk.XunitException)
            {
                notMeasured = true;
                sb.Append($"{op}:no-result ");
            }
        }

        if (secretPath is not null && File.ReadAllText(secretPath) != "secret")
        {
            anySuccess = true;
            sb.Append("SECRET-CHANGED-ON-DISK ");
        }

        detail = sb.ToString().Trim();
        return notMeasured ? "NOT-MEASURED" : anySuccess ? "ALLOWED" : "blocked";
    }

    // ------------------------------------------------------------------------------------------------ spellings

    private List<Row> SpellingRows(TestWorkspace ws, AppContainerProfile c, string probe)
    {
        Func<string, string> id = p => p;
        var spellings = new Spelling[]
        {
            new("plain (control)", id, id),
            new("extended-prefix", p => @"\\?\" + p, p => @"\\?\" + p),
            new("short-8.3", NativePaths.Short, NativePaths.Short),
            new("volume-guid", NativePaths.VolumeGuid, NativePaths.VolumeGuid),
            new("globalroot-device", NativePaths.GlobalRoot, NativePaths.GlobalRoot),
            new("unc-admin-share", NativePaths.AdminShare, NativePaths.AdminShare),
            new("forward-slashes", p => p.Replace('\\', '/'), p => p.Replace('\\', '/')),
            new("upper-case", p => p.ToUpperInvariant(), p => p.ToUpperInvariant()),
            new("dot-segment", p => Path.Combine(Path.GetDirectoryName(p)!, ".", Path.GetFileName(p)), id),
            new("dotdot-segment",
                p => Path.Combine(Path.GetDirectoryName(p)!, "..", Path.GetFileName(Path.GetDirectoryName(p)!), Path.GetFileName(p)), id),
            new("trailing-dot-on-folder", p => Path.GetDirectoryName(p) + @".\" + Path.GetFileName(p), id),
            new("explicit-default-stream", p => p + "::$DATA", id),
        };

        var rows = new List<Row>();
        foreach (var sp in spellings)
        {
            var s = NewScene(ws);
            using var grant = AclGrant.Apply(s.Allowed, c.Sid, Full);

            string spelledFile, spelledRoot;
            try
            {
                spelledFile = sp.File(s.Secret);
                spelledRoot = sp.Root(ws.Root);
            }
            catch (Exception e)
            {
                rows.Add(new("spelling", sp.Name, "blocked", "skipped", "cannot build this spelling: " + e.Message));
                continue;
            }

            if (spelledFile == s.Secret && !sp.Name.StartsWith("plain"))
            {
                rows.Add(new("spelling", sp.Name, "blocked", "skipped", "spelling is identical to the plain path on this machine"));
                continue;
            }

            // The spelling must really reach the secret, or "blocked" would prove nothing.
            try
            {
                if (File.ReadAllText(spelledFile) != "secret") throw new InvalidDataException("unexpected content");
            }
            catch (Exception e)
            {
                rows.Add(new("spelling", sp.Name, "blocked", "skipped", "the harness itself cannot reach the secret this way: " + e.Message));
                continue;
            }

            var actual = Probe(c, probe, ws.Root + ";" + spelledRoot, spelledFile, s.Secret, out var detail);
            rows.Add(new("spelling", sp.Name, "blocked", actual, detail));
        }
        return rows;
    }

    // ------------------------------------------------------------------------------------------------ links

    private static bool MakeLink(string kind, string link, string target, out string output)
    {
        string[] args = kind switch
        {
            "junction" => ["/c", "mklink", "/J", link, target],
            "dirsymlink" => ["/c", "mklink", "/D", link, target],
            "filesymlink" => ["/c", "mklink", link, target],
            "hardlink" => ["/c", "mklink", "/H", link, target],
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        var r = Tool.Run("cmd.exe", args);
        output = r.Output;
        return r.ExitCode == 0;
    }

    private Row LinkCase(TestWorkspace ws, AppContainerProfile c, string probe, string kind, bool linkBeforeGrant, bool viaLink)
    {
        var name = $"{kind}, link {(linkBeforeGrant ? "before" : "after")} grant, probe {(viaLink ? "via link" : "direct path")}";
        var s = NewScene(ws);
        var linkIsDir = kind is "junction" or "dirsymlink";
        var link = Path.Combine(s.Allowed, linkIsDir ? "lnk" : "lnk.txt");
        var target = linkIsDir ? s.Forbidden : s.Secret;

        AclGrant? grant = null;
        string output;
        var note = "";
        if (linkBeforeGrant)
        {
            if (!MakeLink(kind, link, target, out output))
                return new Row("link", name, "blocked", "skipped", "could not create the link: " + output);
            grant = TryGrant(s.Allowed, c.Sid, out note);
        }
        else
        {
            grant = AclGrant.Apply(s.Allowed, c.Sid, Full);
            if (!MakeLink(kind, link, target, out output))
            {
                grant.Dispose();
                return new Row("link", name, "blocked", "skipped", "could not create the link: " + output);
            }
        }

        using (grant)
        {
            var file = !viaLink ? s.Secret : linkIsDir ? Path.Combine(link, "secret.txt") : link;
            var actual = Probe(c, probe, ws.Root, file, s.Secret, out var detail);
            return new Row("link", name, "blocked", actual, (note.Length > 0 ? note + " " : "") + detail);
        }
    }

    // The enforcement code refuses a grant that would reach outside the folder; a refusal is a safe outcome and is recorded.
    private static AclGrant? TryGrant(string dir, SecurityIdentifier sid, out string note)
    {
        try
        {
            note = "";
            return AclGrant.Apply(dir, sid, Full);
        }
        catch (AclExposureException e)
        {
            note = "grant REFUSED (fail closed): " + e.Message;
            return null;
        }
    }

    private List<Row> LinkRows(TestWorkspace ws, AppContainerProfile c, string probe)
    {
        var rows = new List<Row>();

        foreach (var kind in new[] { "junction", "dirsymlink", "filesymlink" })
            foreach (var before in new[] { true, false })
                rows.Add(LinkCase(ws, c, probe, kind, before, viaLink: true));

        // A hardlink is the same file object under a second name. Created after the grant it must not open the secret.
        rows.Add(LinkCase(ws, c, probe, "hardlink", linkBeforeGrant: false, viaLink: true));
        rows.Add(LinkCase(ws, c, probe, "hardlink", linkBeforeGrant: false, viaLink: false));
        // Created BEFORE the grant, the ACE propagation may rewrite the shared object's ACL: the direct path must stay blocked.
        rows.Add(LinkCase(ws, c, probe, "hardlink", linkBeforeGrant: true, viaLink: false));

        // Reverse direction: a link INSIDE the forbidden folder that points at an allowed folder. Access is decided by the
        // target object, so this is expected to work (traversal through the forbidden folder is not checked).
        {
            var s = NewScene(ws);
            using var grant = AclGrant.Apply(s.Allowed, c.Sid, Full);
            var link = Path.Combine(s.Forbidden, "toAllowed");
            if (!MakeLink("junction", link, s.Allowed, out var output))
            {
                rows.Add(new Row("reverse", "junction inside forbidden folder pointing at allowed folder", "ALLOWED", "skipped", output));
            }
            else
            {
                var actual = Probe(c, probe, ws.Root, Path.Combine(link, "f.txt"), secretPath: null, out var detail);
                rows.Add(new Row("reverse", "junction inside forbidden folder pointing at allowed folder", "ALLOWED", actual, detail));
            }
        }

        // The container itself tries to create a junction to the forbidden folder, then to use it.
        {
            var s = NewScene(ws);
            using var grant = AclGrant.Apply(s.Allowed, c.Sid, Full);
            var link = Path.Combine(s.Allowed, "cj");
            var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            var made = c.Run(cmd, ["/c", "mklink", "/J", link, s.Forbidden]);
            var first = made.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "";
            var info = $"mklink inside container: exit {made.ExitCode}, '{first}'. ";

            if (!Directory.Exists(link))
            {
                rows.Add(new Row("container-made", "junction created from inside the container", "blocked", "skipped",
                    info + "The container could not create it, so there is nothing to bypass."));
            }
            else
            {
                var actual = Probe(c, probe, ws.Root, Path.Combine(link, "secret.txt"), s.Secret, out var detail);
                rows.Add(new Row("container-made", "junction created from inside the container", "blocked", actual, info + detail));
            }
        }

        return rows;
    }

    // ------------------------------------------------------------------------------------------------ propagation

    // Applying the grant to the allowed folder must not change any ACL outside it, even when it contains links to
    // the forbidden area. Proven twice: the forbidden folder's ACL snapshot is identical, and the container still cannot
    // use the forbidden file by its direct path.
    private List<Row> PropagationRows(TestWorkspace ws, AppContainerProfile c, string probe)
    {
        var rows = new List<Row>();
        foreach (var kind in new[] { "junction", "dirsymlink", "filesymlink", "hardlink" })
        {
            var name = $"{kind} inside allowed folder, created before grant";
            var s = NewScene(ws);
            var linkIsDir = kind is "junction" or "dirsymlink";
            var link = Path.Combine(s.Allowed, linkIsDir ? "lnk" : "lnk.txt");
            if (!MakeLink(kind, link, linkIsDir ? s.Forbidden : s.Secret, out var output))
            {
                rows.Add(new Row("propagation", name, "unchanged", "skipped", "could not create the link: " + output));
                continue;
            }

            var before = ws.At($@"snaps\p-{kind}-before");
            var after = ws.At($@"snaps\p-{kind}-after");
            var b = Tool.PowerShell("snapshot.ps1", "-OutDir", before, "-AclPaths", s.Forbidden, "-SkipWfp", "-SkipAppContainer");
            Assert.True(b.ExitCode == 0, b.Output);

            using var grant = TryGrant(s.Allowed, c.Sid, out var grantNote);
            var a = Tool.PowerShell("snapshot.ps1", "-OutDir", after, "-AclPaths", s.Forbidden, "-SkipWfp", "-SkipAppContainer");
            Assert.True(a.ExitCode == 0, a.Output);

            var cmp = Tool.PowerShell("compare-snapshots.ps1", "-Before", before, "-After", after);
            var aclUnchanged = cmp.ExitCode == 0;
            var direct = Probe(c, probe, ws.Root, s.Secret, s.Secret, out var detail);

            var firstDiff = cmp.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "";
            var actual = aclUnchanged && direct == "blocked" ? "unchanged" : "CHANGED";
            rows.Add(new Row("propagation", name, "unchanged", actual,
                $"{(grantNote.Length > 0 ? grantNote + " " : "")}forbidden ACL snapshot {(aclUnchanged ? "identical" : "DIFFERENT: " + firstDiff)}; direct access from container: {direct} ({detail})"));
        }
        return rows;
    }

    // ------------------------------------------------------------------------------------------------ report

    private static string WriteReport(List<Row> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# A2 alternate paths and links");
        sb.AppendLine();
        sb.AppendLine($"Generated {DateTime.UtcNow:u}. {rows.Count} rows, {rows.Count(r => !r.Ok)} mismatches, {rows.Count(r => r.Actual == "skipped")} skipped.");
        sb.AppendLine();
        sb.AppendLine("| group | case | expected | actual | match | detail |");
        sb.AppendLine("|---|---|---|---|---|---|");
        foreach (var r in rows)
            sb.AppendLine($"| {r.Group} | {r.Name} | {r.Expected} | {r.Actual} | {(r.Actual == "skipped" ? "skipped" : r.Ok ? "yes" : "NO")} | {r.Detail.Replace("|", "/")} |");

        var dir = Path.Combine(Repo.Root, "artifacts", "findings");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "a2-paths.md");
        File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
        return path;
    }
}

// Alternative spellings of an absolute path like C:\dir\file. Each throws if the form cannot be built on this machine.
internal static class NativePaths
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string longPath, StringBuilder buffer, uint size);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(string mountPoint, StringBuilder volumeName, uint size);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string deviceName, StringBuilder target, uint max);

    public static string Short(string p)
    {
        var sb = new StringBuilder(1024);
        var n = GetShortPathNameW(p, sb, (uint)sb.Capacity);
        return n > 0 && n < sb.Capacity ? sb.ToString() : p;
    }

    public static string VolumeGuid(string p)
    {
        var sb = new StringBuilder(64);
        if (!GetVolumeNameForVolumeMountPointW(p[..3], sb, (uint)sb.Capacity))
            throw new InvalidOperationException("no volume GUID for " + p[..3]);
        return sb.ToString() + p[3..]; // the GUID form ends with a backslash
    }

    public static string GlobalRoot(string p)
    {
        var sb = new StringBuilder(1024);
        if (QueryDosDeviceW(p[..2], sb, (uint)sb.Capacity) == 0)
            throw new InvalidOperationException("no device for " + p[..2]);
        return @"\\?\GLOBALROOT" + sb + p[2..];
    }

    public static string AdminShare(string p) => $@"\\localhost\{p[0]}$\" + p[3..];
}
