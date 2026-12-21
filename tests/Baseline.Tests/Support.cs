using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;
using Xunit;

namespace MagenGuard.Baseline.Tests;

// ------------------------------------------------------------------ conditional facts

public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows()) Skip = "Windows only";
    }
}

public sealed class AdminWindowsFactAttribute : FactAttribute
{
    public AdminWindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "Windows only";
            return;
        }
        if (!IsElevated()) Skip = "Requires an elevated prompt (WFP dump needs administrator rights)";
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}

// ------------------------------------------------------------------ repo and tool lookup

internal static class Repo
{
    public static readonly string Root = FindRoot();

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "tests", "ProbeApp", "ProbeApp.csproj")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Could not locate the MagenGuard repo root from " + AppContext.BaseDirectory);
    }

    // The newest built <project>.dll under tests/<project>/bin.
    public static string FindDll(string project)
    {
        var bin = Path.Combine(Root, "tests", project, "bin");
        if (!Directory.Exists(bin))
            throw new FileNotFoundException($"{project} has not been built (no {bin}). Run build.ps1 first.");

        var newest = Directory.GetFiles(bin, project + ".dll", SearchOption.AllDirectories)
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .FirstOrDefault();
        return newest ?? throw new FileNotFoundException($"{project}.dll not found under {bin}");
    }

    public static string Script(string name) => Path.Combine(Root, "tools", name);
}

// ------------------------------------------------------------------ temp workspace

public sealed class TestWorkspace : IDisposable
{
    public string Root { get; }

    // baseDirectory lets a test pick an ASCII-only location (cmd files and some launchers mishandle non-ASCII paths).
    public TestWorkspace(string? baseDirectory = null)
    {
        Root = Path.Combine(baseDirectory ?? Path.GetTempPath(), "mg-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
    }

    public string At(string relative) => Path.Combine(Root, relative);

    public string CreateDir(string relative)
    {
        var p = At(relative);
        Directory.CreateDirectory(p);
        return p;
    }

    public void Dispose()
    {
        try
        {
            foreach (var f in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories))
                File.SetAttributes(f, FileAttributes.Normal);
            Directory.Delete(Root, recursive: true);
        }
        catch
        {
            // Best effort; temp folders are disposable.
        }
    }
}

// ------------------------------------------------------------------ ProbeApp runner

public sealed class ProbeOutcome
{
    public int ExitCode { get; }
    public JsonElement Json { get; }

    public ProbeOutcome(int exitCode, JsonElement json)
    {
        ExitCode = exitCode;
        Json = json;
    }

    public bool Success => Json.GetProperty("success").GetBoolean();

    public int? Win32Error =>
        Json.TryGetProperty("win32Error", out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : null;

    public string? ErrorName => Text(Json, "errorName");

    public string? ExtraString(string key) =>
        Json.TryGetProperty("extra", out var extra) ? Text(extra, key) : null;

    public int ExtraInt(string key) => Json.GetProperty("extra").GetProperty(key).GetInt32();

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}

public sealed class RunningProbe : IDisposable
{
    private readonly Process _process;
    private readonly Task<string> _stdout;
    private readonly Task<string> _stderr;

    internal RunningProbe(Process process)
    {
        _process = process;
        _stdout = process.StandardOutput.ReadToEndAsync();
        _stderr = process.StandardError.ReadToEndAsync();
    }

    public ProbeOutcome Wait(int timeoutMs = 30000)
    {
        if (!_process.WaitForExit(timeoutMs))
        {
            _process.Kill(entireProcessTree: true);
            throw new TimeoutException("ProbeApp did not finish in time");
        }
        _process.WaitForExit(); // flush async readers

        var lines = _stdout.Result.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var last = lines.LastOrDefault()
                   ?? throw new InvalidOperationException($"ProbeApp printed nothing. stderr: {_stderr.Result}");
        using var doc = JsonDocument.Parse(last);
        return new ProbeOutcome(_process.ExitCode, doc.RootElement.Clone());
    }

    public void Dispose()
    {
        try { if (!_process.HasExited) _process.Kill(entireProcessTree: true); } catch { /* already gone */ }
        _process.Dispose();
    }
}

public static class ProbeRunner
{
    // testRoots == null removes MG_TEST_ROOTS from the child environment.
    public static RunningProbe Start(string? testRoots, params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(Repo.FindDll("ProbeApp"));
        foreach (var a in args) psi.ArgumentList.Add(a);

        if (testRoots is null) psi.Environment.Remove("MG_TEST_ROOTS");
        else psi.Environment["MG_TEST_ROOTS"] = testRoots;

        return new RunningProbe(Process.Start(psi) ?? throw new InvalidOperationException("could not start dotnet"));
    }

    public static ProbeOutcome Run(string? testRoots, params string[] args)
    {
        using var running = Start(testRoots, args);
        return running.Wait();
    }
}

// ------------------------------------------------------------------ NetServer handle

public sealed class AcceptEntry
{
    public string? Remote { get; init; }
    public string? Local { get; init; }
}

public sealed class NetServerHandle : IDisposable
{
    private readonly Process _process;
    private readonly string _logPath;

    public int Port { get; }

    private NetServerHandle(Process process, string logPath, int port)
    {
        _process = process;
        _logPath = logPath;
        Port = port;
    }

    public static NetServerHandle Start(TestWorkspace ws)
    {
        var logPath = ws.At("server.log");
        var readyPath = ws.At("server.ready");

        var psi = new ProcessStartInfo("dotnet") { UseShellExecute = false };
        psi.ArgumentList.Add(Repo.FindDll("NetServer"));
        foreach (var a in new[] { "--bind", "127.0.0.1", "--port", "0", "--log", logPath, "--ready-file", readyPath })
            psi.ArgumentList.Add(a);

        var process = Process.Start(psi) ?? throw new InvalidOperationException("could not start NetServer");
        try
        {
            var port = WaitForPort(readyPath, 15000);
            return new NetServerHandle(process, logPath, port);
        }
        catch
        {
            try { process.Kill(entireProcessTree: true); } catch { /* ignore */ }
            throw;
        }
    }

    public static int WaitForPort(string readyFile, int timeoutMs)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                if (File.Exists(readyFile) && int.TryParse(File.ReadAllText(readyFile).Trim(), out var port) && port > 0)
                    return port;
            }
            catch (IOException)
            {
                // The writer may still hold the file; retry.
            }
            Thread.Sleep(50);
        }
        throw new TimeoutException($"'{readyFile}' did not appear with a port in {timeoutMs} ms");
    }

    public List<AcceptEntry> ReadAccepts()
    {
        var result = new List<AcceptEntry>();
        if (!File.Exists(_logPath)) return result;

        using var stream = new FileStream(_logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            using var doc = JsonDocument.Parse(line);
            var root = doc.RootElement;
            if (root.TryGetProperty("event", out var ev) && ev.GetString() == "accept")
            {
                result.Add(new AcceptEntry
                {
                    Remote = root.TryGetProperty("remote", out var r) ? r.GetString() : null,
                    Local = root.TryGetProperty("local", out var l) ? l.GetString() : null,
                });
            }
        }
        return result;
    }

    public List<AcceptEntry> WaitForAccepts(int atLeast, int timeoutMs = 5000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        var entries = ReadAccepts();
        while (entries.Count < atLeast && DateTime.UtcNow < deadline)
        {
            Thread.Sleep(50);
            entries = ReadAccepts();
        }
        return entries;
    }

    public void Dispose()
    {
        try { if (!_process.HasExited) _process.Kill(entireProcessTree: true); } catch { /* already gone */ }
        _process.Dispose();
    }
}

// ------------------------------------------------------------------ external tools (PowerShell, icacls)

public sealed record ToolResult(int ExitCode, string Output);

public static class Tool
{
    public static ToolResult Run(string fileName, params string[] args)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = Process.Start(psi) ?? throw new InvalidOperationException("could not start " + fileName);
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(120000))
        {
            p.Kill(entireProcessTree: true);
            throw new TimeoutException(fileName + " did not finish in time");
        }
        p.WaitForExit();
        return new ToolResult(p.ExitCode, (stdout.Result + stderr.Result).Trim());
    }

    public static ToolResult PowerShell(string scriptName, params string[] args)
    {
        var all = new List<string> { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", Repo.Script(scriptName) };
        all.AddRange(args);
        return Run("powershell.exe", all.ToArray());
    }
}
