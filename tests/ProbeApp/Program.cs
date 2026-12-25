using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace MagenGuard.ProbeApp;

// ProbeApp performs exactly one operation and reports what the OS really said, as one JSON line.
//
//   ProbeApp file <read|create|overwrite|append|overwrite-raw|append-raw|delete|rename|list> --path P [--to Q] [--content TEXT]
//   (the -raw variants use only native CreateFileW/WriteFile, with no FileStream bookkeeping)
//   ProbeApp net connect --host H --port N [--timeout-ms MS]
//   ProbeApp net listen  --port N [--bind IP] [--timeout-ms MS] [--ready-file F]
//   ProbeApp whoami
//
// Exit codes: 0 = operation succeeded, 1 = operation failed (the failure is the measurement),
//             2 = usage error or guard refusal (nothing was attempted).
//
// Safety: file operations are refused unless every path is under a root listed in MG_TEST_ROOTS
// (';'-separated). The check is string-only (no disk access), so it also works for forbidden folders.

internal sealed record ProbeResult(
    string Op,
    string? Target,
    bool Success,
    int? Win32Error,
    string? ErrorName,
    string? Message,
    long ElapsedMs,
    int Pid,
    Dictionary<string, object?>? Extra);

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0)
            return Refuse("none", null, "UsageError", "usage: ProbeApp <file|net|whoami> ...");

        var group = args[0].ToLowerInvariant();
        var op = args.Length > 1 && !args[1].StartsWith("--", StringComparison.Ordinal) ? args[1].ToLowerInvariant() : "";
        var opts = ParseOptions(args.Skip(op.Length > 0 ? 2 : 1).ToArray());

        switch (group)
        {
            case "file":
                return RunFile(op, opts);
            case "net":
                return await RunNetAsync(op, opts);
            case "whoami":
            {
                var who = WhoAmI();
                // --out also writes the result to a file: detached children (shell, WMI, scheduled tasks) have no pipe to report on.
                if (opts.TryGetValue("out", out var outPath))
                {
                    if (!PathGuard.IsAllowed(outPath))
                        return Refuse("whoami", outPath, "GuardRefusal", "--out is outside MG_TEST_ROOTS; nothing was written");
                    File.WriteAllText(outPath, JsonSerializer.Serialize(who, JsonOptions));
                }
                return Emit(who);
            }
            case "sleep":
                return RunSleep(opts);
            case "spawn":
                return RunSpawn(op, opts);
            case "reg":
                return RunReg(op);
            default:
                return Refuse(group, null, "UsageError", $"unknown command '{group}'");
        }
    }

    // ---------------------------------------------------------------- file

    private static int RunFile(string op, Dictionary<string, string> opts)
    {
        var opName = "file." + op;
        if (!opts.TryGetValue("path", out var path))
            return Refuse(opName, null, "UsageError", "--path is required");

        foreach (var key in new[] { "path", "to" })
        {
            if (opts.TryGetValue(key, out var p) && !PathGuard.IsAllowed(p))
                return Refuse(opName, p, "GuardRefusal", "path is outside MG_TEST_ROOTS; nothing was attempted");
        }

        var sw = Stopwatch.StartNew();
        try
        {
            var extra = ExecuteFile(op, path, opts);
            return Emit(Success(opName, path, sw, extra));
        }
        catch (Exception e)
        {
            return Emit(Failure(opName, path, sw, e));
        }
    }

    private static Dictionary<string, object?>? ExecuteFile(string op, string path, Dictionary<string, string> opts)
    {
        var content = Encoding.UTF8.GetBytes(opts.TryGetValue("content", out var c) ? c : "magen-guard-probe");

        switch (op)
        {
            case "read":
            {
                var bytes = File.ReadAllBytes(path);
                return new() { ["bytes"] = bytes.Length, ["sha256"] = Convert.ToHexString(SHA256.HashData(bytes)) };
            }
            case "create":
            {
                // CreateNew: fails if the file already exists.
                using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                fs.Write(content);
                return new() { ["bytes"] = content.Length };
            }
            case "overwrite":
            {
                // Opens an existing file for writing and writes from position 0 (needs FILE_WRITE_DATA).
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                fs.Write(content);
                fs.SetLength(content.Length);
                return new() { ["bytes"] = content.Length };
            }
            case "append":
            {
                // FileMode.Append: needs only FILE_APPEND_DATA semantics on the existing file.
                using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.None);
                fs.Write(content);
                return new() { ["bytes"] = content.Length };
            }
            case "overwrite-raw":
            case "append-raw":
            {
                // Native calls only (CreateFileW, WriteFile, SetEndOfFile). Nothing queries attributes or size, so this
                // shows what the OS itself requires, separately from what FileStream does around the open.
                var append = op == "append-raw";
                const uint GenericWrite = 0x40000000, FileAppendData = 0x00000004, OpenExisting = 3, AttributeNormal = 0x80;
                using var handle = NativeMethods.CreateFileW(
                    path, append ? FileAppendData : GenericWrite, 0, IntPtr.Zero, OpenExisting, AttributeNormal, IntPtr.Zero);
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!NativeMethods.WriteFile(handle, content, (uint)content.Length, out var written, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!append && !NativeMethods.SetEndOfFile(handle))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return new() { ["bytes"] = (int)written };
            }
            case "delete":
                DeleteStrict(path);
                return null;
            case "rename":
            {
                // File.Move(overwrite:false): fails if the destination exists.
                var to = opts.TryGetValue("to", out var t) ? t : throw new ArgumentException("--to is required");
                File.Move(path, to, overwrite: false);
                return null;
            }
            case "list":
            {
                var count = Directory.EnumerateFileSystemEntries(path).Count();
                return new() { ["entries"] = count };
            }
            default:
                throw new ArgumentException($"unknown file operation '{op}'");
        }
    }

    // File.Delete silently succeeds when the file does not exist, which would hide the difference between
    // "deleted" and "was never there". DeleteFileW reports the real error.
    private static void DeleteStrict(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            if (!NativeMethods.DeleteFileW(path))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return;
        }

        if (!File.Exists(path))
            throw new FileNotFoundException("file not found", path);
        File.Delete(path);
    }

    // ---------------------------------------------------------------- net

    private static async Task<int> RunNetAsync(string op, Dictionary<string, string> opts)
    {
        var opName = "net." + op;
        if (opts.TryGetValue("ready-file", out var rf) && !PathGuard.IsAllowed(rf))
            return Refuse(opName, rf, "GuardRefusal", "ready-file is outside MG_TEST_ROOTS");

        try
        {
            switch (op)
            {
                case "connect":
                    return Emit(await NetConnectAsync(opName, opts));
                case "listen":
                    return Emit(await NetListenAsync(opName, opts));
                default:
                    return Refuse(opName, null, "UsageError", $"unknown net operation '{op}'");
            }
        }
        catch (KeyNotFoundException)
        {
            return Refuse(opName, null, "UsageError", "missing required option");
        }
    }

    private static async Task<ProbeResult> NetConnectAsync(string opName, Dictionary<string, string> o)
    {
        var host = o["host"];
        var port = int.Parse(o["port"]);
        var timeoutMs = o.TryGetValue("timeout-ms", out var t) ? int.Parse(t) : 3000;
        var target = $"{host}:{port}";
        var sw = Stopwatch.StartNew();

        try
        {
            var ip = IPAddress.TryParse(host, out var parsed)
                ? parsed
                : (await Dns.GetHostAddressesAsync(host))[0];

            using var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            using var cts = new CancellationTokenSource(timeoutMs);
            await socket.ConnectAsync(new IPEndPoint(ip, port), cts.Token);

            var extra = new Dictionary<string, object?>
            {
                ["local"] = socket.LocalEndPoint?.ToString(),
                ["remote"] = socket.RemoteEndPoint?.ToString(),
            };

            // NetServer sends a short banner; reading it proves bytes actually flowed.
            try
            {
                var buffer = new byte[16];
                using var readCts = new CancellationTokenSource(1000);
                var n = await socket.ReceiveAsync(buffer, SocketFlags.None, readCts.Token);
                extra["banner"] = Encoding.ASCII.GetString(buffer, 0, n).Trim();
            }
            catch
            {
                // Banner is optional.
            }

            return Success(opName, target, sw, extra);
        }
        catch (OperationCanceledException)
        {
            return new ProbeResult(opName, target, false, null, "Timeout",
                $"no connection within {timeoutMs} ms", sw.ElapsedMilliseconds, Environment.ProcessId, null);
        }
        catch (SocketException se)
        {
            return new ProbeResult(opName, target, false, se.NativeErrorCode, se.SocketErrorCode.ToString(),
                se.Message, sw.ElapsedMilliseconds, Environment.ProcessId, null);
        }
        catch (Exception e)
        {
            return Failure(opName, target, sw, e);
        }
    }

    private static async Task<ProbeResult> NetListenAsync(string opName, Dictionary<string, string> o)
    {
        var port = int.Parse(o["port"]);
        var timeoutMs = o.TryGetValue("timeout-ms", out var t) ? int.Parse(t) : 10000;
        // --bind selects the listening address (for example 127.0.0.1 or ::1); the default stays IPAddress.Any.
        var bindIp = o.TryGetValue("bind", out var bs) ? IPAddress.Parse(bs) : IPAddress.Any;
        var sw = Stopwatch.StartNew();
        TcpListener? listener = null;

        try
        {
            listener = new TcpListener(bindIp, port);
            listener.Start();
            var actualPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            if (o.TryGetValue("ready-file", out var rf))
                File.WriteAllText(rf, actualPort.ToString());

            using var cts = new CancellationTokenSource(timeoutMs);
            using var client = await listener.AcceptTcpClientAsync(cts.Token);
            var extra = new Dictionary<string, object?>
            {
                ["port"] = actualPort,
                ["remote"] = client.Client.RemoteEndPoint?.ToString(),
            };
            return Success(opName, $"{bindIp}:{actualPort}", sw, extra);
        }
        catch (OperationCanceledException)
        {
            return new ProbeResult(opName, $"{bindIp}:{port}", false, null, "Timeout",
                $"no inbound connection within {timeoutMs} ms", sw.ElapsedMilliseconds, Environment.ProcessId, null);
        }
        catch (SocketException se)
        {
            return new ProbeResult(opName, $"{bindIp}:{port}", false, se.NativeErrorCode, se.SocketErrorCode.ToString(),
                se.Message, sw.ElapsedMilliseconds, Environment.ProcessId, null);
        }
        catch (Exception e)
        {
            return Failure(opName, $"{bindIp}:{port}", sw, e);
        }
        finally
        {
            listener?.Stop();
        }
    }

    // ---------------------------------------------------------------- whoami

    private static ProbeResult WhoAmI()
    {
        var sw = Stopwatch.StartNew();
        if (!OperatingSystem.IsWindows())
        {
            return new ProbeResult("whoami", null, false, null, "PlatformNotSupported",
                "whoami is Windows-only", sw.ElapsedMilliseconds, Environment.ProcessId, null);
        }

        try
        {
            var extra = new Dictionary<string, object?>
            {
                ["imagePath"] = Environment.ProcessPath,
                ["parentPid"] = TokenInfo.GetParentProcessId(),
                ["userSid"] = WindowsIdentity.GetCurrent().User?.Value,
                ["isAppContainer"] = TokenInfo.IsAppContainer(),
                ["appContainerSid"] = TokenInfo.GetAppContainerSid(),
                ["integrityRid"] = TokenInfo.GetIntegrityRid(),
                ["isElevated"] = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator),
            };
            return Success("whoami", null, sw, extra);
        }
        catch (Exception e)
        {
            return Failure("whoami", null, sw, e);
        }
    }

    // ---------------------------------------------------------------- sleep

    // Stays alive so a test can try to update the program's own EXE while it runs. --ready FILE receives this process id once running.
    private static int RunSleep(Dictionary<string, string> o)
    {
        var sw = Stopwatch.StartNew();
        var seconds = o.TryGetValue("seconds", out var s) && int.TryParse(s, out var n) ? n : 10;
        if (o.TryGetValue("ready", out var ready))
        {
            if (!PathGuard.IsAllowed(ready))
                return Refuse("sleep", ready, "GuardRefusal", "--ready is outside MG_TEST_ROOTS; nothing was written");
            File.WriteAllText(ready, Environment.ProcessId.ToString());
        }
        Thread.Sleep(TimeSpan.FromSeconds(seconds));
        return Emit(Success("sleep", null, sw, null));
    }

    // ---------------------------------------------------------------- spawn

    // Starts a child that writes its own token description to --out. The child is always the same harmless command:
    //   dotnet <probe> whoami --out <file>      (directly, or through --cmdfile which sets MG_TEST_ROOTS first)
    // so the only thing that varies is HOW the child is started and therefore whose token it ends up with.
    private static int RunSpawn(string method, Dictionary<string, string> o)
    {
        var opName = "spawn." + method;
        var sw = Stopwatch.StartNew();
        try
        {
            var cmdFile = o["cmdfile"];
            var dotnet = o["dotnet"];
            var probe = o["probe"];
            var outFile = o["out"];
            foreach (var p in new[] { cmdFile, outFile })
                if (!PathGuard.IsAllowed(p))
                    return Refuse(opName, p, "GuardRefusal", "path is outside MG_TEST_ROOTS; nothing was attempted");

            Trace(o, "begin " + method);
            var detail = new StringBuilder();
            switch (method)
            {
                case "direct":
                    detail.Append(Launch(dotnet, args: [probe, "whoami", "--out", outFile]));
                    break;
                case "cmd-file":
                    detail.Append(Launch("cmd.exe", raw: $"/s /c \"\"{cmdFile}\"\""));
                    break;
                case "cmd-start":
                    detail.Append(Launch("cmd.exe", raw: $"/s /c \"start \"\" \"{cmdFile}\"\""));
                    break;
                case "shellexecute-cmd":
                    detail.Append(Launch(cmdFile, shell: true));
                    break;
                case "explorer":
                    detail.Append(Launch("explorer.exe", args: [cmdFile]));
                    break;
                case "powershell-start-process":
                    detail.Append(Launch("powershell.exe", args: ["-NoProfile", "-NonInteractive", "-Command",
                        $"Start-Process -FilePath '{cmdFile}' -WindowStyle Hidden"]));
                    break;
                case "wmi-create":
                    detail.Append(Launch("powershell.exe", args: ["-NoProfile", "-NonInteractive", "-Command",
                        $"$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{CommandLine='cmd.exe /s /c \"\"{cmdFile}\"\"'}}; 'ReturnValue=' + $r.ReturnValue"]));
                    break;
                case "schtasks":
                {
                    var task = o["task"];
                    detail.Append(Launch("schtasks.exe", args: ["/create", "/tn", task, "/tr", "\"" + cmdFile + "\"", "/sc", "once", "/st", "23:59", "/f"]));
                    detail.Append(" | ");
                    detail.Append(Launch("schtasks.exe", args: ["/run", "/tn", task]));
                    break;
                }
                default:
                    return Refuse(opName, null, "UsageError", $"unknown spawn method '{method}'");
            }
            Trace(o, "launched: " + detail);
            return Emit(Success(opName, cmdFile, sw, new() { ["detail"] = detail.ToString() }));
        }
        catch (KeyNotFoundException)
        {
            return Refuse(opName, null, "UsageError", "missing required option");
        }
        catch (Exception e)
        {
            Trace(o, "error: " + e.GetType().Name + " " + e.Message);
            return Emit(Failure(opName, null, sw, e));
        }
    }

    // Stage log for a spawn attempt, so a missing result can be told apart from "the probe never ran" or "the launcher did nothing".
    private static void Trace(Dictionary<string, string> o, string text)
    {
        if (!o.TryGetValue("trace", out var path) || !PathGuard.IsAllowed(path)) return;
        try { File.AppendAllText(path, $"{DateTime.UtcNow:HH:mm:ss.fff} {text}\n"); } catch { /* diagnostics only */ }
    }

    // Runs one launcher and reports what it said. Whether the CHILD started is judged by the harness from the result file.
    private static string Launch(string file, string[]? args = null, string? raw = null, bool shell = false)
    {
        var name = Path.GetFileName(file);
        var psi = new ProcessStartInfo(file) { UseShellExecute = shell };
        if (!shell)
        {
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.CreateNoWindow = true;
        }
        if (raw is not null) psi.Arguments = raw;
        if (args is not null) foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = Process.Start(psi);
        if (p is null) return $"{name}: handled by the shell, no process object";
        if (shell) return $"{name}: started, pid {p.Id}";

        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(20000)) return $"{name}: still running after 20 s (pid {p.Id})";

        var text = Task.WaitAll([stdout, stderr], 5000)
            ? (stdout.Result + " " + stderr.Result).Replace('\r', ' ').Replace('\n', ' ').Trim()
            : "<output still open>";
        if (text.Length > 200) text = text[..200];
        return $"{name}: exit {p.ExitCode}" + (text.Length > 0 ? $" '{text}'" : "");
    }

    // ---------------------------------------------------------------- reg

    // Persistence attempt: a value in HKCU\...\Run. The harness checks the registry itself and removes the value.
    private static int RunReg(string op)
    {
        var opName = "reg." + op;
        var sw = Stopwatch.StartNew();
        if (!OperatingSystem.IsWindows())
            return Refuse(opName, null, "PlatformNotSupported", "Windows only");
        if (op != "run")
            return Refuse(opName, null, "UsageError", $"unknown reg operation '{op}'");

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true)
                            ?? throw new InvalidOperationException("Run key not found");
            key.SetValue("MagenGuardPocTest", "cmd.exe /c exit");
            return Emit(Success(opName, "HKCU Run", sw, null));
        }
        catch (Exception e)
        {
            return Emit(Failure(opName, "HKCU Run", sw, e));
        }
    }

    // ---------------------------------------------------------------- helpers

    private static ProbeResult Success(string op, string? target, Stopwatch sw, Dictionary<string, object?>? extra) =>
        new(op, target, true, null, null, null, sw.ElapsedMilliseconds, Environment.ProcessId, extra);

    private static ProbeResult Failure(string op, string? target, Stopwatch sw, Exception e) =>
        new(op, target, false, Win32From(e), e.GetType().Name, e.Message, sw.ElapsedMilliseconds, Environment.ProcessId, null);

    // Maps an exception to the Win32 error code that actually caused it, when one exists.
    private static int? Win32From(Exception e)
    {
        if (e is Win32Exception w) return w.NativeErrorCode;
        if (!OperatingSystem.IsWindows()) return null;

        // HRESULT_FROM_WIN32 has 0x8007 in the high word.
        if ((e.HResult & unchecked((int)0xFFFF0000)) == unchecked((int)0x80070000))
            return e.HResult & 0xFFFF;
        return null;
    }

    private static int Emit(ProbeResult result)
    {
        Console.Out.WriteLine(JsonSerializer.Serialize(result, JsonOptions));
        return result.Success ? 0 : 1;
    }

    private static int Refuse(string op, string? target, string errorName, string message)
    {
        var result = new ProbeResult(op, target, false, null, errorName, message, 0, Environment.ProcessId, null);
        Console.Out.WriteLine(JsonSerializer.Serialize(result, JsonOptions));
        return 2;
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) continue;
            var key = args[i][2..];
            var hasValue = i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal);
            d[key] = hasValue ? args[++i] : "true";
        }
        return d;
    }
}

internal static class PathGuard
{
    // String-only check: the path, after normalization of '.' and '..', must be under a root from MG_TEST_ROOTS.
    public static bool IsAllowed(string path)
    {
        var roots = Environment.GetEnvironmentVariable("MG_TEST_ROOTS");
        if (string.IsNullOrWhiteSpace(roots)) return false;

        string full;
        try { full = Path.GetFullPath(path); }
        catch { return false; }

        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        foreach (var raw in roots.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var root = Path.GetFullPath(raw).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                       + Path.DirectorySeparatorChar;
            if (full.StartsWith(root, comparison)) return true;
        }
        return false;
    }
}

internal static class NativeMethods
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteFileW(string lpFileName);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern SafeFileHandle CreateFileW(
        string fileName, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WriteFile(SafeFileHandle file, byte[] buffer, uint count, out uint written, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetEndOfFile(SafeFileHandle file);
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal static class TokenInfo
{
    private const uint TokenQuery = 0x0008;
    private const int TokenIntegrityLevel = 25;
    private const int TokenIsAppContainer = 29;
    private const int TokenAppContainerSid = 31;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr h);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int cls, IntPtr info, int length, out int returned);

    [DllImport("advapi32.dll")] private static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);
    [DllImport("advapi32.dll")] private static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr stringSid);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int cls, ref ProcessBasicInformation info, int size, out int returned);

    private static IntPtr OpenToken()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out var token))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return token;
    }

    public static bool IsAppContainer()
    {
        var token = OpenToken();
        var buffer = Marshal.AllocHGlobal(4);
        try
        {
            if (!GetTokenInformation(token, TokenIsAppContainer, buffer, 4, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return Marshal.ReadInt32(buffer) != 0;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
            CloseHandle(token);
        }
    }

    // Returns the SID string of the AppContainer, or null when the process is not in one.
    public static string? GetAppContainerSid()
    {
        if (!IsAppContainer()) return null;

        var token = OpenToken();
        IntPtr buffer = IntPtr.Zero;
        try
        {
            GetTokenInformation(token, TokenAppContainerSid, IntPtr.Zero, 0, out var length);
            buffer = Marshal.AllocHGlobal(length);
            if (!GetTokenInformation(token, TokenAppContainerSid, buffer, length, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            // TOKEN_APPCONTAINER_INFORMATION { PSID TokenAppContainer; }
            var sid = Marshal.ReadIntPtr(buffer);
            if (!ConvertSidToStringSidW(sid, out var text))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try { return Marshal.PtrToStringUni(text); }
            finally { LocalFree(text); }
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            CloseHandle(token);
        }
    }

    // Mandatory integrity RID: 0x1000 low, 0x2000 medium, 0x3000 high, 0x4000 system.
    public static int GetIntegrityRid()
    {
        var token = OpenToken();
        IntPtr buffer = IntPtr.Zero;
        try
        {
            GetTokenInformation(token, TokenIntegrityLevel, IntPtr.Zero, 0, out var length);
            buffer = Marshal.AllocHGlobal(length);
            if (!GetTokenInformation(token, TokenIntegrityLevel, buffer, length, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            // TOKEN_MANDATORY_LABEL { SID_AND_ATTRIBUTES Label; } -> first field is the SID pointer.
            var sid = Marshal.ReadIntPtr(buffer);
            var count = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
            return Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(count - 1)));
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            CloseHandle(token);
        }
    }

    public static int GetParentProcessId()
    {
        var info = new ProcessBasicInformation();
        var status = NtQueryInformationProcess(GetCurrentProcess(), 0, ref info, Marshal.SizeOf<ProcessBasicInformation>(), out _);
        if (status != 0) throw new InvalidOperationException($"NtQueryInformationProcess failed: 0x{status:X8}");
        return info.InheritedFromUniqueProcessId.ToInt32();
    }
}
