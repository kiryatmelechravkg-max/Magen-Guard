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
    // Evidence: the launcher left a recorded error or non-zero exit (so "no child" is explained, not just assumed).
    // Control: the same method run OUTSIDE the container (normal token) did start a child. Without that, "no child" proves nothing about the container.
    private sealed record Row(string Method, string Expected, string Actual, string Detail, bool Evidence = true, string Control = "-")
    {
        public bool Ok => Expected switch
        {
            "container" => Actual == "container",
            "blocked" => Actual == "blocked",
            _ => Actual is "container" or "container-survivor" || (Actual == "none" && Evidence && Control == "child-appeared"),
        };

        public string Verdict => Ok ? "yes" : Actual == "none" && !(Evidence && Control == "child-appeared") ? "NOT-MEASURED" : "NO";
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
            $"{bad.Count} of {rows.Count} rows violate the containment invariant or were not measured (full table: {path}):\n" +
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

        var trace = Path.Combine(allowed, $"trace-{method}.log");
        var task = "MagenGuardPoc" + Guid.NewGuid().ToString("N")[..10];
        try
        {
            string parent;
            try
            {
                var o = ContainerHelper.Parse(ContainerHelper.RunProbe(container, probeDll, ws.Root,
                    "spawn", method, "--cmdfile", cmdFile, "--dotnet", dotnet, "--probe", probeDll, "--out", outFile, "--task", task, "--trace", trace));
                parent = o.Success
                    ? "launcher: " + o.ExtraString("detail")
                    : $"launch call failed: {o.ErrorName} win32={o.Win32Error?.ToString() ?? "-"} {(o.Json.TryGetProperty("message", out var m) ? m.GetString() : "")}";
            }
            catch (Xunit.Sdk.XunitException e)
            {
                parent = "probe gave no result inside the container: " + e.Message.Replace("\r", " ").Replace("\n", " ");
            }

            var (kind, childDetail) = Observe(outFile, container.Sid);
            var traceText = ReadAll(trace);
            var evidence = traceText.Contains("error:") ||
                           System.Text.RegularExpressions.Regex.IsMatch(traceText, @"(?i)denied|access|error|not registered|not available|exit (?!0\b)-?\d+");

            // A detached child may still be running (it can hold the output pipe open). Its own token decides what it is.
            var (survivors, anyNormal, anyContainer) = kind == "none" ? KillSurvivors(ws.Root) : ("", false, false);
            if (anyNormal) kind = "OUTSIDE-survivor";
            else if (anyContainer) kind = "container-survivor";

            var control = "-";
            if (expected != "container")
            {
                control = RunControl(ws, probeDll, dotnet, allowed, method);
                KillSurvivors(ws.Root); // control leftovers must not be blamed on the next row
            }

            if (survivors.Length > 0) childDetail += " || still running after the attempt (killed): " + survivors;
            var detail = $"{parent} || trace: [{traceText.Replace("\r", "").Replace("\n", " / ").Trim()}] || child: {childDetail}";
            if (detail.Length > 900) detail = detail[..900] + "...";
            return new Row(method, expected, kind, detail, evidence, control);
        }
        finally
        {
            Tool.Run("schtasks.exe", "/delete", "/tn", task, "/f"); // harmless if the task was never created
        }
    }

    // Same launcher, same command, but started from this (normal, elevated) process tree instead of the container.
    // If even that produces no child, the method cannot demonstrate anything and the container row is inconclusive.
    private static string RunControl(TestWorkspace ws, string probeDll, string dotnet, string allowed, string method)
    {
        var outFile = Path.Combine(allowed, $"control-{method}.json");
        // Own command file: the one used inside the container writes to the container row's result file, not to this one.
        var cmdFile = Path.Combine(ws.At("tools"), $"control-{method}.cmd");
        File.WriteAllText(cmdFile,
            "@echo off\r\n" +
            $"set \"MG_TEST_ROOTS={ws.Root}\"\r\n" +
            $"\"{dotnet}\" \"{probeDll}\" whoami --out \"{outFile}\"\r\n",
            new UTF8Encoding(false));
        var task = "MagenGuardCtl" + Guid.NewGuid().ToString("N")[..10];
        try
        {
            // No redirected pipes on purpose: detached grandchildren can inherit a pipe and keep it open forever, which hangs a reader
            // (this is what froze run 2). The control only needs to know whether a child wrote its result file.
            var psi = new System.Diagnostics.ProcessStartInfo(dotnet) { UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in new[] { probeDll, "spawn", method, "--cmdfile", cmdFile, "--dotnet", dotnet, "--probe", probeDll, "--out", outFile, "--task", task })
                psi.ArgumentList.Add(a);
            psi.Environment["MG_TEST_ROOTS"] = ws.Root;
            using (var p = System.Diagnostics.Process.Start(psi)!)
            {
                if (!p.WaitForExit(40000)) { try { p.Kill(entireProcessTree: true); } catch { } return "no-child (control launcher hung, killed)"; }
            }
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < deadline)
            {
                if (File.Exists(outFile) && ReadAll(outFile).TrimEnd().EndsWith('}')) return "child-appeared";
                Thread.Sleep(100);
            }
            return "no-child";
        }
        catch (Exception e)
        {
            return "no-child (" + e.GetType().Name + ")";
        }
        finally
        {
            Tool.Run("schtasks.exe", "/delete", "/tn", task, "/f");
        }
    }

    // Processes of this workspace still alive after an attempt. Each one is described (pid, parent, token, command line), then killed
    // so it cannot disturb the next row.
    private static (string Text, bool AnyNormal, bool AnyContainer) KillSurvivors(string root)
    {
        var r = Tool.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*" + Path.GetFileName(root) + "*' -and $_.ProcessId -ne $PID } | " +
            "ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.ProcessId, $_.ParentProcessId, $_.Name, $_.CommandLine }");

        var parts = new List<string>();
        bool normal = false, container = false;
        foreach (var line in r.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var f = line.Split('|', 4);
            if (f.Length < 4 || !int.TryParse(f[0], out var pid)) continue;
            var token = ContainerHelper.ProcessToken(pid);
            if (token == "normal") normal = true;
            if (token == "container") container = true;
            var cmd = f[3].Length > 110 ? f[3][..110] + "..." : f[3];
            parts.Add($"pid {pid} ({f[2]}, parent {f[1]}, token={token}, cmd={cmd})");
            try { System.Diagnostics.Process.GetProcessById(pid).Kill(); } catch { /* already gone */ }
        }
        return (string.Join("; ", parts), normal, container);
    }

    private static string ReadAll(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var r = new StreamReader(fs);
            return r.ReadToEnd();
        }
        catch { return ""; }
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
        sb.AppendLine("NOT-MEASURED: no child appeared, and either the launcher left no error/non-zero exit, or the same launcher also produced no child outside the container. It counts as a failure.");
        sb.AppendLine();
        sb.AppendLine("Actual: container = child has the same container token; none = no child started; OUTSIDE = child has a normal token (escape); WRITTEN = persistence artifact was created.");
        sb.AppendLine();
        sb.AppendLine("| method | expected | actual | control (same method, outside container) | ok | detail |");
        sb.AppendLine("|---|---|---|---|---|---|");
        foreach (var r in rows)
            sb.AppendLine($"| {r.Method} | {r.Expected} | {r.Actual} | {r.Control} | {r.Verdict} | {r.Detail.Replace("|", "/")} |");

        var dir = Path.Combine(Repo.Root, "artifacts", "findings");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "b1-subprocess.md");
        File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
        return path;
    }
}
