using System.Text.Json;
using Microsoft.Win32;
using Xunit;

namespace MagenGuard.Baseline.Tests;

// Phase 1c measures whether children of a contained process escape. These baselines prove the measuring chain works
// OUTSIDE a container, so "no child" or "blocked" in the container tests cannot come from a broken harness.
public class SpawnTests
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValueName = "MagenGuardPocTest";

    [WindowsFact]
    public void Spawned_child_outside_a_container_reports_a_normal_token_through_the_result_file()
    {
        using var ws = new TestWorkspace();
        var outFile = ws.At("child.json");

        var r = ProbeRunner.Run(ws.Root, "spawn", "direct",
            "--cmdfile", ws.At("unused.cmd"), "--dotnet", "dotnet", "--probe", Repo.FindDll("ProbeApp"), "--out", outFile);
        Assert.True(r.Success, r.Json.ToString());

        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!File.Exists(outFile) && DateTime.UtcNow < deadline) Thread.Sleep(100);
        Assert.True(File.Exists(outFile), "the child wrote no result file");

        using var doc = JsonDocument.Parse(File.ReadAllText(outFile));
        var extra = doc.RootElement.GetProperty("extra");
        Assert.False(extra.GetProperty("isAppContainer").GetBoolean());
        Assert.Contains(extra.GetProperty("integrityRid").GetInt32(), new[] { 8192, 12288 }); // medium or high
    }

    [WindowsFact]
    public void Registry_run_write_succeeds_outside_a_container_and_the_harness_sees_and_removes_it()
    {
        using var ws = new TestWorkspace();
        try
        {
            var r = ProbeRunner.Run(ws.Root, "reg", "run");
            Assert.True(r.Success, r.Json.ToString());

            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath);
            Assert.NotNull(key?.GetValue(RunValueName));
        }
        finally
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
            key?.DeleteValue(RunValueName, throwOnMissingValue: false);
        }
    }
}
