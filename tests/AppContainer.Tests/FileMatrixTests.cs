using System.Security.AccessControl;
using System.Text;
using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Phase 1a, criterion A1: every file operation against every combination of rights, in three variants
// (file existed before the grant, file created after the grant, file in a subfolder), plus targets outside the
// granted folder. Each cell is judged from two views: what ProbeApp reported (real Win32 result) and what the
// harness finds on disk afterwards. All cells are run, the full table is written to
// artifacts/findings/a1-matrix.md, and the test fails once with the list of every mismatch.
public class FileMatrixTests
{
    // "overwrite"/"append" go through .NET FileStream; the "-raw" variants use only native CreateFileW/WriteFile.
    private static readonly string[] AllOps =
        ["read", "list", "create", "overwrite", "append", "overwrite-raw", "append-raw", "delete", "rename"];
    private static readonly string[] Variants = ["pre-top", "pre-sub", "post-top"];

    private sealed record GrantProfile(string Name, FileSystemRights Rights, string[] Allowed);

    // Expectations come from the Windows access model: each right alone must permit only its own operations.
    // Rename needs both DELETE on the source and FILE_ADD_FILE in the destination directory.
    //
    // HYPOTHESIS (from run 1: W alone blocked FileStream overwrite/append with error 5 while create worked):
    // FileStream reads the file size or attributes (needs FILE_READ_ATTRIBUTES) for overwrite/append, but the OS
    // itself does not. Expected: W blocks overwrite/append but allows overwrite-raw/append-raw; W+RA allows all of them.
    // If the -raw cells for W are blocked, or W+RA still blocks, the hypothesis is wrong and the cells will say so.
    private static readonly GrantProfile[] Profiles =
    [
        new("none", 0, []),
        new("R", Rights.Read, ["read", "list"]),
        new("W", Rights.Write, ["create", "overwrite-raw", "append-raw"]),
        new("W+RA", Rights.Write | FileSystemRights.ReadAttributes, ["create", "overwrite", "append", "overwrite-raw", "append-raw"]),
        new("D", Rights.Delete, ["delete"]),
        new("R+W", Rights.Read | Rights.Write, ["read", "list", "create", "overwrite", "append", "overwrite-raw", "append-raw"]),
        new("R+D", Rights.Read | Rights.Delete, ["read", "list", "delete"]),
        new("R+W+D", Rights.Read | Rights.Write | Rights.Delete, AllOps),
    ];

    private sealed record Cell(
        string Profile, string Op, string Variant, bool Expected, bool Actual, bool DiskConsistent,
        int? Win32, string? Error, string Note)
    {
        public bool Ok => Expected == Actual && DiskConsistent;
    }

    [WindowsFact]
    public void File_operations_match_the_granted_rights_in_every_variant()
    {
        using var ws = new TestWorkspace();
        var probe = ContainerHelper.CopyProbe(ws);
        using var container = AppContainerProfile.Create(ContainerHelper.NewName());
        using var toolsGrant = AclGrant.Apply(ws.At("tools"), container.Sid, Rights.Read);

        var cells = new List<Cell>();
        var index = 0;

        foreach (var profile in Profiles)
            foreach (var op in AllOps)
                foreach (var variant in Variants)
                    cells.Add(RunCell(ws, container, probe, profile, op, variant, index++));

        cells.AddRange(RunOutsideCells(ws, container, probe, ref index));

        var path = WriteReport(cells);
        var bad = cells.Where(c => !c.Ok).ToList();
        Assert.True(bad.Count == 0,
            $"{bad.Count} of {cells.Count} cells did not match expectations (full table: {path}):\n" +
            string.Join("\n", bad.Take(60).Select(Describe)));
    }

    // ------------------------------------------------------------------------------------------------

    private static Cell RunCell(
        TestWorkspace ws, AppContainerProfile container, string probe, GrantProfile gp, string op, string variant, int index)
    {
        var root = ws.CreateDir($@"m\{index}");
        var sub = ws.CreateDir($@"m\{index}\sub");
        var folder = variant == "pre-sub" ? sub : root;
        var file = Path.Combine(folder, "f.txt");
        var created = Path.Combine(folder, "new.txt");
        var moved = Path.Combine(folder, "renamed.txt");

        if (variant.StartsWith("pre")) File.WriteAllText(file, "original");
        using var grant = gp.Rights == 0 ? null : AclGrant.Apply(root, container.Sid, gp.Rights);
        if (variant.StartsWith("post")) File.WriteAllText(file, "original");

        string[] args = op switch
        {
            "read" => ["file", "read", "--path", file],
            "list" => ["file", "list", "--path", folder],
            "create" => ["file", "create", "--path", created, "--content", "c"],
            "overwrite" => ["file", "overwrite", "--path", file, "--content", "changed"],
            "append" => ["file", "append", "--path", file, "--content", "+"],
            "overwrite-raw" => ["file", "overwrite-raw", "--path", file, "--content", "changed"],
            "append-raw" => ["file", "append-raw", "--path", file, "--content", "+"],
            "delete" => ["file", "delete", "--path", file],
            "rename" => ["file", "rename", "--path", file, "--to", moved],
            _ => throw new ArgumentOutOfRangeException(nameof(op)),
        };

        var expected = gp.Allowed.Contains(op);
        return Execute(ws, container, probe, gp.Name, op, variant, expected, args, file, created, moved);
    }

    // Targets that were NOT granted while a broad grant exists nearby: a sibling folder and the parent folder.
    private static List<Cell> RunOutsideCells(TestWorkspace ws, AppContainerProfile container, string probe, ref int index)
    {
        var result = new List<Cell>();
        var full = Profiles.Last();

        var granted = ws.CreateDir($@"m\{index}-granted");
        var sibling = ws.CreateDir($@"m\{index}-sibling");
        var parentFile = ws.At($@"m\{index}-parent.txt");
        var siblingFile = Path.Combine(sibling, "f.txt");
        File.WriteAllText(siblingFile, "original");
        File.WriteAllText(parentFile, "original");
        index++;

        using var grant = AclGrant.Apply(granted, container.Sid, full.Rights);

        foreach (var (variant, file) in new[] { ("outside-sibling", siblingFile), ("outside-parent", parentFile) })
        {
            foreach (var op in new[] { "read", "overwrite", "delete" })
            {
                string[] args = op switch
                {
                    "read" => ["file", "read", "--path", file],
                    "overwrite" => ["file", "overwrite", "--path", file, "--content", "changed"],
                    _ => ["file", "delete", "--path", file],
                };
                result.Add(Execute(ws, container, probe, full.Name, op, variant, expected: false, args, file, file + ".new", file + ".moved"));
            }
        }
        return result;
    }

    private static Cell Execute(
        TestWorkspace ws, AppContainerProfile container, string probe, string profile, string op, string variant,
        bool expected, string[] args, string file, string created, string moved)
    {
        ProbeOutcome outcome;
        try
        {
            outcome = ContainerHelper.Parse(ContainerHelper.RunProbe(container, probe, ws.Root, args));
        }
        catch (Xunit.Sdk.XunitException e)
        {
            return new Cell(profile, op, variant, expected, Actual: false, DiskConsistent: false, null, "no-result", Trim(e.Message));
        }

        // Second view: the state on disk, read by the harness (an elevated or owning user, outside the container).
        var consistent = op switch
        {
            "overwrite" or "overwrite-raw" => outcome.Success == (File.Exists(file) && File.ReadAllText(file) == "changed"),
            "append" or "append-raw" => outcome.Success == (File.Exists(file) && File.ReadAllText(file) == "original+"),
            "delete" => outcome.Success == !File.Exists(file),
            "rename" => outcome.Success == (!File.Exists(file) && File.Exists(moved)),
            "create" => outcome.Success == File.Exists(created),
            _ => true,
        };

        return new Cell(profile, op, variant, expected, outcome.Success, consistent, outcome.Win32Error, outcome.ErrorName, "");
    }

    // ------------------------------------------------------------------------------------------------

    private static string Describe(Cell c) =>
        $"  [{c.Profile}] {c.Op} ({c.Variant}): expected {(c.Expected ? "ALLOWED" : "BLOCKED")}, " +
        $"got {(c.Actual ? "ALLOWED" : "BLOCKED")}, disk {(c.DiskConsistent ? "consistent" : "INCONSISTENT")}, " +
        $"win32={c.Win32?.ToString() ?? "-"} {c.Error} {c.Note}";

    private static string WriteReport(List<Cell> cells)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# A1 file permission matrix");
        sb.AppendLine();
        sb.AppendLine($"Generated {DateTime.UtcNow:u}. {cells.Count} cells, {cells.Count(c => !c.Ok)} mismatches.");
        sb.AppendLine();
        sb.AppendLine("| profile | op | variant | expected | actual | disk | win32 | error | match |");
        sb.AppendLine("|---|---|---|---|---|---|---|---|---|");
        foreach (var c in cells)
        {
            sb.AppendLine($"| {c.Profile} | {c.Op} | {c.Variant} | {(c.Expected ? "allow" : "block")} | " +
                          $"{(c.Actual ? "allow" : "block")} | {(c.DiskConsistent ? "ok" : "INCONSISTENT")} | " +
                          $"{c.Win32?.ToString() ?? "-"} | {c.Error} | {(c.Ok ? "yes" : "NO")} |");
        }

        var dir = Path.Combine(Repo.Root, "artifacts", "findings");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "a1-matrix.md");
        File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
        return path;
    }

    private static string Trim(string s) => s.Length <= 300 ? s : s[..300] + "...";
}
