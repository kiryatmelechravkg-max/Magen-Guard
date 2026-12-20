using System.Text.Json;
using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;

namespace MagenGuard.AppContainer.Tests;

internal static class ContainerHelper
{
    public static string NewName() => "mg.test." + Guid.NewGuid().ToString("N")[..12];

    public static string DotnetExe()
    {
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(dir.Trim(), "dotnet.exe");
            if (File.Exists(candidate)) return candidate;
        }
        var fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        return File.Exists(fallback) ? fallback : throw new FileNotFoundException("dotnet.exe not found on PATH or in Program Files");
    }

    // Copies the built ProbeApp into the workspace so the container is granted access to the copy,
    // never to the repo (which may live in a protected folder).
    public static string CopyProbe(TestWorkspace ws)
    {
        var source = Path.GetDirectoryName(Repo.FindDll("ProbeApp"))!;
        var target = ws.CreateDir(@"tools\ProbeApp");
        foreach (var file in Directory.GetFiles(source))
            File.Copy(file, Path.Combine(target, Path.GetFileName(file)), overwrite: true);
        return Path.Combine(target, "ProbeApp.dll");
    }

    // Runs ProbeApp inside the container (dotnet.exe + ProbeApp.dll), with MG_TEST_ROOTS set.
    public static LaunchResult RunProbe(AppContainerProfile profile, string probeDll, string testRoots, params string[] probeArgs)
    {
        var args = new List<string> { probeDll };
        args.AddRange(probeArgs);
        return profile.Run(DotnetExe(), args, new Dictionary<string, string> { ["MG_TEST_ROOTS"] = testRoots });
    }

    // ProbeApp prints one JSON line; this returns it, or fails with the full captured output.
    public static ProbeOutcome Parse(LaunchResult r)
    {
        var last = r.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .LastOrDefault(l => l.StartsWith('{'));
        if (last is null)
            throw new Xunit.Sdk.XunitException(
                $"ProbeApp produced no JSON inside the container (exit code {r.ExitCode}, timed out: {r.TimedOut}). Output:\n{r.Output}");

        using var doc = JsonDocument.Parse(last);
        return new ProbeOutcome(r.ExitCode, doc.RootElement.Clone());
    }
}
