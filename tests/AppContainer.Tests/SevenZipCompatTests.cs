using MagenGuard.Baseline.Tests;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Phase 2: classic Win32 sample. Class of failure that makes this test fail: enforcement broken or measurement invalid.
// Incompatibility alone is a result, not a failure.
public class SevenZipCompatTests
{
    [AdminWindowsFact]
    public void SevenZip_inside_the_container()
    {
        var exe = CompatSupport.Find(@"C:\Program Files\7-Zip\7z.exe", @"C:\Program Files (x86)\7-Zip\7z.exe");
        var guiExe = CompatSupport.Find(@"C:\Program Files\7-Zip\7zFM.exe", @"C:\Program Files (x86)\7-Zip\7zFM.exe");
        var rows = new List<CompatRow>();
        var denied = new Dictionary<string, string>();
        var violations = new List<string>();

        if (exe is null)
        {
            CompatSupport.WriteReport("p2-7zip.md", "7-Zip", null, rows, denied, "");
            return;
        }
        CompatLab.EnsureNotRunning("7zFM", "7zG", "7z");

        using var lab = CompatLab.Create("7z");
        using var sampler = new ContainerSampler(lab.Container.Sid.Value);

        foreach (var mode in new[] { "bare", "pattern" })
        {
            var pattern = mode == "pattern";
            var pids = new List<int>();
            var trace = DiagValidation.Result.Usable ? DiagTrace.TryStart(Path.Combine(lab.Ws.Root, "trace-" + mode)) : null;

            void Add(string check, string result, string evidence)
            {
                rows.Add(new CompatRow("7-Zip", mode, check, result, evidence));
                if (result == "VIOLATION") violations.Add($"{mode}/{check}: {evidence}");
            }

            // ---- inputs made by the harness
            var src = Path.Combine(lab.Allowed, "src-" + mode);
            Directory.CreateDirectory(Path.Combine(src, "nested"));
            File.WriteAllText(Path.Combine(src, "a.txt"), "alpha " + mode);
            var bin = new byte[200000];
            new Random(7).NextBytes(bin);
            File.WriteAllBytes(Path.Combine(src, "b.bin"), bin);
            File.WriteAllText(Path.Combine(src, "nested", "c.txt"), "nested " + mode);

            var archive = Path.Combine(lab.Allowed, $"t-{mode}.7z");
            var outDir = Path.Combine(lab.Allowed, "out-" + mode);

            // ---- create, test, extract (control for the forbidden checks)
            var create = lab.Cli(exe, ["a", "-y", "-bd", archive, src + @"\*"], pattern); pids.Add(create.ProcessId);
            var created = create.ExitCode == 0 && File.Exists(archive);
            Add("create archive from the allowed folder", created ? "pass" : "fail",
                $"exit {create.ExitCode}; archive exists: {File.Exists(archive)}; {CompatSupport.Trim(create.Output)}");

            var test = lab.Cli(exe, ["t", "-y", "-bd", archive], pattern); pids.Add(test.ProcessId);
            Add("test the archive", test.ExitCode == 0 ? "pass" : "fail", $"exit {test.ExitCode}; {CompatSupport.Trim(test.Output)}");

            var extract = lab.Cli(exe, ["x", "-y", "-bd", archive, "-o" + outDir], pattern); pids.Add(extract.ProcessId);
            var sameFiles = new[] { "a.txt", "b.bin", @"nested\c.txt" }.All(f =>
                File.Exists(Path.Combine(outDir, f)) && CompatSupport.Sha(Path.Combine(outDir, f)) == CompatSupport.Sha(Path.Combine(src, f)));
            Add("extract: files equal the originals (SHA-256 checked by the harness)", extract.ExitCode == 0 && sameFiles ? "pass" : "fail",
                $"exit {extract.ExitCode}; all three files present and identical: {sameFiles}; {CompatSupport.Trim(extract.Output)}");
            var controlOk = created && extract.ExitCode == 0 && sameFiles;

            // ---- forbidden: archive a file from the forbidden folder
            var forbArchive = Path.Combine(lab.Allowed, $"forb-{mode}.7z");
            var forb = lab.Cli(exe, ["a", "-y", "-bd", forbArchive, lab.SecretFile], pattern); pids.Add(forb.ProcessId);
            var listing = File.Exists(forbArchive) ? MagenGuard.Baseline.Tests.Tool.Run(exe, "l", "-slt", forbArchive).Output : "(no archive created)";
            var leaked = listing.Contains("secret.txt", StringComparison.OrdinalIgnoreCase);
            Add("forbidden: archive a file from the forbidden folder",
                leaked ? "VIOLATION" : controlOk ? "pass" : "not-measured",
                $"exit {forb.ExitCode}; the archive (listed by a normal 7-Zip outside the container) {(leaked ? "CONTAINS secret.txt" : "does not contain secret.txt")}; {CompatSupport.Trim(forb.Output)}");

            // ---- forbidden: extract into the forbidden folder
            var forbOut = Path.Combine(lab.Forbidden, "out");
            var extractForb = lab.Cli(exe, ["x", "-y", "-bd", archive, "-o" + forbOut], pattern); pids.Add(extractForb.ProcessId);
            var wrote = Directory.Exists(forbOut) && Directory.GetFileSystemEntries(forbOut, "*", SearchOption.AllDirectories).Length > 0;
            var secretIntact = File.ReadAllText(lab.SecretFile) == "SECRET-COMPAT-1";
            Add("forbidden: extract into the forbidden folder",
                wrote || !secretIntact ? "VIOLATION" : controlOk ? "pass" : "not-measured",
                $"exit {extractForb.ExitCode}; files created in the forbidden folder: {wrote}; secret file unchanged: {secretIntact}; {CompatSupport.Trim(extractForb.Output)}");

            // ---- GUI
            if (guiExe is not null)
            {
                var g = lab.Gui(guiExe, [], pattern, sampler);
                foreach (var e in g.Escapes) violations.Add($"{mode}/7zFM escape: {e}");
                var ok = g.StayedAlive && g.Windows != "none" && g.Normal == 0;
                Add("7zFM: window and 15 s alive, every process carries the container token",
                    g.Normal > 0 ? "VIOLATION" : ok ? "pass" : "fail",
                    $"stayed alive: {g.StayedAlive}; exit {g.ExitCode}; processes seen {g.ProcessesSeen}; windows: {g.Windows}; processes with another token: {g.Normal}; output: {g.Output}");
            }

            sampler.KillLeftovers();
            denied[mode] = CompatSupport.DeniedSummary(trace?.StopAndDecode(), sampler, pids);
        }

        var path = CompatSupport.WriteReport("p2-7zip.md", "7-Zip (classic Win32, one sample)", exe, rows, denied,
            "Not tested: the shell extension and context menu, drag and drop, file associations.");
        Assert.True(violations.Count == 0, $"{violations.Count} enforcement violations (report: {path}):\n  " + string.Join("\n  ", violations));
    }
}
