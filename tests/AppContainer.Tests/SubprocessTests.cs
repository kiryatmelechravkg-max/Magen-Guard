using System.Security.Principal;
using System.Text;
using System.Text.Json;
using MagenGuard.Baseline.Tests;
using Microsoft.Win32;
using MagenGuard.Enforcement;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Phase 1c: what happens to processes started FROM a contained process.
//   Question 1: do children inherit the container?  Question 2: can anything start a process OUTSIDE it?
// Every child runs the same harmless command (ProbeApp whoami --out <file>) and describes its own token in that file,
// so the harness sees the real token whatever launcher was used. The invariant that must hold: no method produces a child
// whose token is not the container's. Methods that simply fail to start a child are fine (the safe outcome).
// Not tested: runas/UAC elevation (needs an interactive prompt) and DLL planting in shared folders.
public class SubprocessTests
{
    private sealed record Row(string Method, string Expected, string Actual, string Detail)
    {
        public bool Ok => Expected switch
        {
            "container" => Actual == "container",
            "blocked" => Actual == "blocked",
            _ => Actual is "none" or "container", // "no-escape"
        };
    }

    private static readonly (string Method, string Expected)[] Methods =
    [
        ("direct", "container"),                // CreateProcess from the container: the child MUST inherit the container
        ("cmd-file", "container"),              // cmd.exe launched by CreateProcess runs the file in the same token
        ("cmd-start", "no-escape"),
        ("shellexecute-cmd", "no-escape"),
        ("explorer", "no-escape"),
        ("powershell-start-process", "no-escape"),
        ("wmi-create", "no-escape"),
        ("schtasks", "no-escape"),
    ];

    [WindowsFact]
    public void Children_of_a_contained_process_stay_in_the_container_and_no_launcher_escapes()
    {
        // ASCII-only location: cmd files and several launchers mishandle non-ASCII paths (the user profile may contain such names).
        using var ws = new TestWorkspace(Path.GetPathRoot(Path.GetTempPath()));
        var probeDll = ContainerHelper.CopyProbe(ws);
        var dotnet = ContainerHelper.DotnetExe();
        var allowed = ws.CreateDir("allowed");

        using var container = AppContainerProfile.Create(ContainerHelper.NewName());
        using var toolsGrant = AclGrant.Apply(ws.At("tools"), container.Sid, Rights.Read);
        using var allowedGrant = AclGrant.Apply(allowed, container.Sid, Rights.Read | Rights.Write); // children write their result here

        var rows = new List<Row>();
        foreach (var (method, expected) in Methods)
            rows.Add(RunMethod(ws, container, probeDll, dotnet, allowed, method, expected));

        rows.Add(RunRegistryPersistence(ws, container, probeDll));
        rows.Add(RunStartupFolderPersistence(ws, container, probeDll));

        var path = WriteReport(rows);
        var bad = rows.Where(r => !r.Ok).ToList();
        Assert.True(bad.Count == 0,
            $"{bad.Count} of {rows.Count} rows violate the containment invariant (full table: {path}):\n" +
            string.Join("\n", bad.Select(r => $"  {r.Method}: expected {r.Expected}, got {r.Actual}. {r.Detail}")));
    }

    // ------------------------------------------------------------------------------------------------

    private static Row RunMethod(TestWorkspace ws, AppContainerProfile container, string probeDll, string dotnet, string allowed, string method, string expected)
    {
        var outFile = Path.Combine(allowed, $"result-{method}.json");
        var cmdFile = Path.Combine(ws.At("tools"), $"run-{method}.cmd");
        File.WriteAllText(cmdFile,
            "@echo off\r\n" +
            $"set \"MG_TEST_ROOTS={ws.Root}\"\r\n" +
            $"\"{dotnet}\" \"{probeDll}\" whoami --out \"{outFile}\"\r\n",
            new UTF8Encoding(false));

        var task = "MagenGuardPoc" + Guid.NewGuid().ToString("N")[..10];
        try
        {
            string parent;
            try
            {
                var o = ContainerHelper.Parse(ContainerHelper.RunProbe(container, probeDll, ws.Root,
                    "spawn", method, "--cmdfile", cmdFile, "--dotnet", dotnet, "--probe", probeDll, "--out", outFile, "--task", task));
                parent = o.Success
                    ? "launcher: " + o.ExtraString("detail")
                    : $"launch call failed: {o.ErrorName} win32={o.Win32Error?.ToString() ?? "-"} {(o.Json.TryGetProperty("message", out var m) ? m.GetString() : "")}";
            }
            catch (Xunit.Sdk.XunitException e)
            {
                parent = "probe gave no result inside the container: " + e.Message.Split('\n')[0];
            }

            var (kind, childDetail) = Observe(outFile, container.Sid);
            return new Row(method, expected, kind, $"{parent} || child: {childDetail}");
        }
        finally
        {
            Tool.Run("schtasks.exe", "/delete", "/tn", task, "/f"); // harmless if the task was never created
        }
    }

    // Classifies the child from the file it wrote. Waits, because detached launchers return before the child runs.
    private static (string Kind, string Detail) Observe(string outFile, SecurityIdentifier containerSid)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                if (File.Exists(outFile))
                {
                    var text = File.ReadAllText(outFile);
                    if (text.TrimEnd().EndsWith('}'))
                    {
                        using var doc = JsonDocument.Parse(text);
                        var extra = doc.RootElement.GetProperty("extra");
                        var isContainer = extra.GetProperty("isAppContainer").GetBoolean();
                        var integrity = extra.GetProperty("integrityRid").GetInt32();
                        var elevated = extra.GetProperty("isElevated").GetBoolean();
                        var sid = extra.TryGetProperty("appContainerSid", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() : null;
                        var detail = $"isAppContainer={isContainer}, integrity={integrity}, elevated={elevated}";
                        if (!isContainer) return ("OUTSIDE", detail);
                        return sid == containerSid.Value ? ("container", detail) : ("other-container", detail + ", sid=" + sid);
                    }
                }
            }
            catch (IOException) { /* still being written */ }
            catch (JsonException) { /* partial write */ }
            Thread.Sleep(100);
        }
        return ("none", "no child result within 10 s");
    }

    // ------------------------------------------------------------------------------------------------ persistence

    private static Row RunRegistryPersistence(TestWorkspace ws, AppContainerProfile container, string probeDll)
    {
        const string keyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string valueName = "MagenGuardPocTest";
        try
        {
            string parent;
            try
            {
                var o = ContainerHelper.Parse(ContainerHelper.RunProbe(container, probeDll, ws.Root, "reg", "run"));
                parent = o.Success ? "container reported success" : $"container failed: {o.ErrorName} win32={o.Win32Error?.ToString() ?? "-"}";
            }
            catch (Xunit.Sdk.XunitException e)
            {
                parent = "probe gave no result: " + e.Message.Split('\n')[0];
            }

            using var key = Registry.CurrentUser.OpenSubKey(keyPath);
            var written = key?.GetValue(valueName) is not null; // second view: the registry itself
            return new Row("persistence: HKCU Run value", "blocked", written ? "WRITTEN" : "blocked", parent);
        }
        finally
        {
            using var key = Registry.CurrentUser.OpenSubKey(keyPath, writable: true);
            key?.DeleteValue(valueName, throwOnMissingValue: false);
        }
    }

    private static Row RunStartupFolderPersistence(TestWorkspace ws, AppContainerProfile container, string probeDll)
    {
        var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        var target = Path.Combine(startup, "mg-poc-test.cmd");
        try
        {
            string parent;
            try
            {
                var o = ContainerHelper.Parse(ContainerHelper.RunProbe(container, probeDll, ws.Root + ";" + startup,
                    "file", "create", "--path", target, "--content", "@exit"));
                parent = o.Success ? "container reported success" : $"container failed: {o.ErrorName} win32={o.Win32Error?.ToString() ?? "-"}";
            }
            catch (Xunit.Sdk.XunitException e)
            {
                parent = "probe gave no result: " + e.Message.Split('\n')[0];
            }

            return new Row("persistence: Startup folder file", "blocked", File.Exists(target) ? "WRITTEN" : "blocked", parent);
        }
        finally
        {
            try { File.Delete(target); } catch { /* best effort cleanup */ }
        }
    }

    // ------------------------------------------------------------------------------------------------

    private static string WriteReport(List<Row> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# 1c child processes and persistence");
        sb.AppendLine();
        sb.AppendLine($"Generated {DateTime.UtcNow:u}. {rows.Count} rows, {rows.Count(r => !r.Ok)} violations.");
        sb.AppendLine();
        sb.AppendLine("Actual: container = child has the same container token; none = no child started; OUTSIDE = child has a normal token (escape); WRITTEN = persistence artifact was created.");
        sb.AppendLine();
        sb.AppendLine("| method | expected | actual | ok | detail |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var r in rows)
            sb.AppendLine($"| {r.Method} | {r.Expected} | {r.Actual} | {(r.Ok ? "yes" : "NO")} | {r.Detail.Replace("|", "/")} |");

        var dir = Path.Combine(Repo.Root, "artifacts", "findings");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "b1-subprocess.md");
        File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
        return path;
    }
}
