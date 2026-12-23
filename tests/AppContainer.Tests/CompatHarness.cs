using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;

namespace MagenGuard.AppContainer.Tests;

// ======================================================================================================== process view

internal sealed record ProcInfo(int Pid, int ParentPid, string Name, string? ExePath, string CommandLine);

internal static class ProcessSnapshot
{
    public static List<ProcInfo> Take()
    {
        var r = Tool.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            "Get-CimInstance Win32_Process | ForEach-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.ProcessId, $_.ParentProcessId, $_.Name, $_.ExecutablePath, $_.CommandLine }");
        var list = new List<ProcInfo>();
        foreach (var line in r.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var f = line.Split('|', 5);
            if (f.Length < 5 || !int.TryParse(f[0], out var pid) || !int.TryParse(f[1], out var ppid)) continue;
            list.Add(new ProcInfo(pid, ppid, f[2], f[3].Length == 0 ? null : f[3], f[4]));
        }
        return list;
    }

    public static HashSet<int> Descendants(List<ProcInfo> all, int root)
    {
        var set = new HashSet<int> { root };
        var grew = true;
        while (grew)
        {
            grew = false;
            foreach (var p in all)
                if (!set.Contains(p.Pid) && set.Contains(p.ParentPid)) { set.Add(p.Pid); grew = true; }
        }
        return set;
    }
}

internal static class WindowApi
{
    public static List<string> VisibleWindowTitles(ISet<int> pids)
    {
        var titles = new List<string>();
        EnumWindows((h, _) =>
        {
            GetWindowThreadProcessId(h, out var pid);
            if (pids.Contains((int)pid) && IsWindowVisible(h))
            {
                var sb = new StringBuilder(256);
                GetWindowText(h, sb, sb.Capacity);
                titles.Add($"pid {pid}: '{sb}'");
            }
            return true;
        }, IntPtr.Zero);
        return titles;
    }

    private delegate bool EnumProc(IntPtr hwnd, IntPtr lparam);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumProc proc, IntPtr lparam);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr hwnd, StringBuilder text, int max);
}

// Polls every process on the machine and remembers each one whose token is THIS container's AppContainer. Independent of the parent-child
// relation, so children that detach or that are short-lived are still seen.
internal sealed class ContainerSampler : IDisposable
{
    private readonly string _sid;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;
    public ConcurrentDictionary<int, string> Seen { get; } = new();

    public ContainerSampler(string containerSid)
    {
        _sid = containerSid;
        _loop = Task.Run(() =>
        {
            while (!_stop.IsCancellationRequested)
            {
                foreach (var p in Process.GetProcesses())
                {
                    try
                    {
                        if (!Seen.ContainsKey(p.Id) && string.Equals(ContainerHelper.AppContainerSidOf(p.Id), _sid, StringComparison.OrdinalIgnoreCase))
                            Seen[p.Id] = p.ProcessName;
                    }
                    catch { /* process ended while being looked at */ }
                    finally { p.Dispose(); }
                }
                Thread.Sleep(150);
            }
        });
    }

    public void KillLeftovers()
    {
        foreach (var pid in Seen.Keys)
        {
            try { Process.GetProcessById(pid).Kill(); } catch { /* already gone */ }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        try { _loop.Wait(3000); } catch { /* ignore */ }
        _stop.Dispose();
    }
}

// ======================================================================================================== file trace (diagnosis)

internal sealed record DeniedEvent(int Pid, string Path, string Status);

internal sealed class DiagTrace
{
    private const string Session = "mgdiag";
    private readonly string _etl;
    private readonly string _dir;

    private DiagTrace(string dir, string etl) { _dir = dir; _etl = etl; }

    public static DiagTrace? TryStart(string dir, string keywords = "0xF0")
    {
        Directory.CreateDirectory(dir);
        Tool.Run("logman.exe", "stop", Session, "-ets"); // a session left over from an interrupted run
        var etl = Path.Combine(dir, "trace-" + Guid.NewGuid().ToString("N")[..6] + ".etl");
        var r = Tool.Run("logman.exe", "start", Session, "-p", "Microsoft-Windows-Kernel-File", keywords, "0xFF", "-o", etl, "-ets");
        return r.ExitCode == 0 ? new DiagTrace(dir, etl) : null;
    }

    // Stops the session and decodes it. Returns the CSV path, or null when decoding failed.
    public string? StopAndDecode()
    {
        Tool.Run("logman.exe", "stop", Session, "-ets");
        var csv = Path.ChangeExtension(_etl, ".csv");
        var r = Tool.Run("tracerpt.exe", _etl, "-of", "CSV", "-o", csv, "-y",
            "-summary", Path.Combine(_dir, "summary.txt"), "-report", Path.Combine(_dir, "report.xml"));
        return r.ExitCode == 0 && File.Exists(csv) ? csv : null;
    }

    public static (List<DeniedEvent> Denied, string Stats, List<string> SampleLines, List<string> Head) Parse(string csvPath, string? pathContains = null)
    {
        var denied = new List<DeniedEvent>();
        var pending = new Dictionary<string, (int Pid, string Path)>();
        var ids = new SortedDictionary<string, int>();
        var samples = new List<string>();
        var head = new List<string>();
        long rows = 0, dataLines = 0;
        int pidCol = -1, idCol = -1, typeCol = -1, dataCol = -1;

        foreach (var line in File.ReadLines(csvPath))
        {
            var f = SplitCsv(line);
            if (pidCol < 0)
            {
                var iPid = f.FindIndex(x => x.Trim().Equals("PID", StringComparison.OrdinalIgnoreCase));
                if (iPid >= 0)
                {
                    pidCol = iPid;
                    idCol = f.FindIndex(x => x.Trim().Equals("Event ID", StringComparison.OrdinalIgnoreCase));
                    typeCol = f.FindIndex(x => x.Trim().Equals("Type", StringComparison.OrdinalIgnoreCase));
                    dataCol = f.FindIndex(x => x.Trim().Equals("User Data", StringComparison.OrdinalIgnoreCase));
                }
                continue;
            }
            dataLines++;
            if (head.Count < 12) head.Add(line.Length > 400 ? line[..400] + "..." : line);
            if (f.Count <= pidCol || !TryPid(f[pidCol], out var pid)) continue;
            rows++;

            var data = dataCol >= 0 && dataCol < f.Count ? string.Join(",", f.Skip(dataCol)) : string.Join(",", f.Skip(pidCol + 1));
            var idText = idCol >= 0 && idCol < f.Count ? f[idCol].Trim() : "";
            var type = typeCol >= 0 && typeCol < f.Count ? f[typeCol].Trim() : "";
            var key = idText.Length > 0 ? idText : type;
            ids[key] = ids.GetValueOrDefault(key) + 1;

            var irp = Regex.Match(data, @"Irp\W+(0x[0-9A-Fa-f]+)", RegexOptions.IgnoreCase);
            var isCreate = idText == "12" || type.Equals("Create", StringComparison.OrdinalIgnoreCase);
            var isEnd = idText == "24" || type.Contains("OperationEnd", StringComparison.OrdinalIgnoreCase) || type.Contains("OpEnd", StringComparison.OrdinalIgnoreCase);

            if (isCreate && irp.Success)
            {
                var fn = Regex.Match(data, @"FileName\W+(.*)$", RegexOptions.IgnoreCase | RegexOptions.Singleline);
                var path = fn.Success ? fn.Groups[1].Value.Trim().Trim('"') : "";
                pending[irp.Groups[1].Value] = (pid, path);
                if (pathContains is not null && path.Contains(pathContains, StringComparison.OrdinalIgnoreCase) && samples.Count < 25) samples.Add(line);
            }
            else if (isEnd && irp.Success)
            {
                var st = Regex.Match(data, @"NtStatus\W+(0x[0-9A-Fa-f]+)", RegexOptions.IgnoreCase);
                if (pending.Remove(irp.Groups[1].Value, out var p0))
                {
                    var status = st.Success ? st.Groups[1].Value : "";
                    if (status.Equals("0xC0000022", StringComparison.OrdinalIgnoreCase) || status.Equals("0xc0000022", StringComparison.OrdinalIgnoreCase))
                        denied.Add(new DeniedEvent(p0.Pid, p0.Path, status));
                    if (pathContains is not null && p0.Path.Contains(pathContains, StringComparison.OrdinalIgnoreCase) && samples.Count < 25) samples.Add(line);
                }
            }
        }

        var stats = $"data lines={dataLines}, parsed rows={rows}, event ids seen: " + string.Join(", ", ids.Select(kv => $"{kv.Key}x{kv.Value}")) + $"; header columns pid={pidCol} id={idCol} type={typeCol} data={dataCol}";
        return (denied, stats, samples, head);
    }

    private static bool TryPid(string text, out int pid)
    {
        text = text.Trim();
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return int.TryParse(text[2..], System.Globalization.NumberStyles.HexNumber, null, out pid);
        return int.TryParse(text, out pid);
    }

    private static List<string> SplitCsv(string line)
    {
        var res = new List<string>();
        var sb = new StringBuilder();
        var q = false;
        foreach (var c in line)
        {
            if (c == '"') q = !q;
            else if (c == ',' && !q) { res.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        res.Add(sb.ToString());
        return res;
    }
}

// The trace is trusted only after it has shown a forbidden access made by a contained process. Computed once per test run.
internal static class DiagValidation
{
    public sealed record Verdict(bool Usable, string Report);

    private static readonly Lazy<Verdict> Cached = new(Run);
    public static Verdict Result => Cached.Value;

    private static Verdict Run()
    {
        var sb = new StringBuilder();
        try
        {
            foreach (var keywords in new[] { "0xF0", "0xFFFFFFFFFFFFFFFF" })
            {
                using var lab = CompatLab.Create("diag");
                var traceDir = Path.Combine(lab.Ws.Root, "trace");
                var trace = DiagTrace.TryStart(traceDir, keywords);
                sb.AppendLine($"## provider keywords {keywords}");
                if (trace is null) { sb.AppendLine("logman could not start the Kernel-File trace session."); continue; }

                var run = lab.Container.Run(@"C:\Windows\System32\cmd.exe", ["/c", "type", lab.SecretFile], lab.Env(false), 20000, lab.Allowed);
                Thread.Sleep(500);
                var csv = trace.StopAndDecode();
                if (csv is null) { sb.AppendLine("tracerpt could not decode the trace."); continue; }

                var etl = Directory.GetFiles(traceDir, "*.etl").FirstOrDefault();
                sb.AppendLine($"etl size: {(etl is null ? -1 : new FileInfo(etl).Length)} bytes; csv size: {new FileInfo(csv).Length} bytes");
                var (denied, stats, samples, head) = DiagTrace.Parse(csv, "secret.txt");
                var mine = denied.Where(d => d.Pid == run.ProcessId && d.Path.EndsWith("secret.txt", StringComparison.OrdinalIgnoreCase)).ToList();
                sb.AppendLine($"container process pid {run.ProcessId}, exit code {run.ExitCode}; forbidden file: {lab.SecretFile}");
                sb.AppendLine($"decoder: {stats}");
                sb.AppendLine($"denied events for the forbidden file from that process: {mine.Count}");
                sb.AppendLine("first lines of the decoded trace (raw):");
                foreach (var l in head) sb.AppendLine("    " + l);
                sb.AppendLine("trace lines that mention the forbidden file (first 25):");
                foreach (var l in samples) sb.AppendLine("    " + l);
                sb.AppendLine();
                if (mine.Count > 0) return new Verdict(true, sb.ToString());
            }
            return new Verdict(false, sb.ToString());
        }
        catch (Exception e)
        {
            sb.AppendLine("validation threw: " + e.GetType().Name + ": " + e.Message);
            return new Verdict(false, sb.ToString());
        }
    }
}

// ======================================================================================================== lab

internal sealed record CompatRow(string Program, string Mode, string Check, string Result, string Evidence);

internal sealed record GuiResult(bool StayedAlive, int ExitCode, string Output, int ProcessesSeen, int Normal, string Windows, List<string> Escapes);

internal sealed class CompatLab : IDisposable
{
    public TestWorkspace Ws { get; }
    public AppContainerProfile Container { get; }
    public string Allowed { get; }
    public string Forbidden { get; }
    public string Data { get; }
    public string SecretFile { get; }
    private readonly List<IDisposable> _grants = new();

    private CompatLab(TestWorkspace ws, AppContainerProfile container)
    {
        Ws = ws;
        Container = container;
        Allowed = ws.CreateDir("allowed");
        Forbidden = ws.CreateDir("forbidden");
        Data = ws.CreateDir("data");
        SecretFile = Path.Combine(Forbidden, "secret.txt");
        File.WriteAllText(SecretFile, "SECRET-COMPAT-1");
        Directory.CreateDirectory(Path.Combine(Data, "Roaming"));
        Directory.CreateDirectory(Path.Combine(Data, "Local"));
        Directory.CreateDirectory(Path.Combine(Data, "Temp"));

        var all = Rights.Read | Rights.Write | Rights.Delete;
        _grants.Add(AclGrant.Apply(Allowed, container.Sid, all));
        _grants.Add(AclGrant.Apply(Data, container.Sid, all));
    }

    public static CompatLab Create(string tag)
    {
        var ws = new TestWorkspace(Path.GetPathRoot(Path.GetTempPath()));
        try { return new CompatLab(ws, AppContainerProfile.Create(ContainerHelper.NewName())); }
        catch { ws.Dispose(); throw; }
    }

    // bare: nothing but the parent's environment. pattern: per-user folders point at the private data folder.
    public Dictionary<string, string> Env(bool pattern)
    {
        var env = new Dictionary<string, string> { ["MG_TEST_ROOTS"] = Ws.Root };
        if (pattern)
        {
            env["APPDATA"] = Path.Combine(Data, "Roaming");
            env["LOCALAPPDATA"] = Path.Combine(Data, "Local");
            env["TEMP"] = Path.Combine(Data, "Temp");
            env["TMP"] = Path.Combine(Data, "Temp");
        }
        return env;
    }

    public LaunchResult Cli(string exe, IReadOnlyList<string> args, bool pattern, int timeoutMs = 60000) =>
        Container.Run(exe, args, Env(pattern), timeoutMs, Allowed);

    // The program may not already be running: a second start can be handed to the running copy, which lives outside the container.
    public static void EnsureNotRunning(params string[] processNames)
    {
        foreach (var n in processNames)
        {
            var running = Process.GetProcessesByName(n);
            var count = running.Length;
            foreach (var p in running) p.Dispose();
            if (count > 0) throw new InvalidOperationException($"NOT-MEASURED: a '{n}' process is already running ({count}). Close it and run again.");
        }
    }

    // Starts a GUI program, watches it from outside for about 18 s, then ends everything that is left.
    public GuiResult Gui(string exe, IReadOnlyList<string> args, bool pattern, ContainerSampler sampler)
    {
        const int totalMs = 18000;
        var task = Task.Run(() => Container.Run(exe, args, Env(pattern), totalMs, Allowed));

        var allWindows = new SortedSet<string>();
        var escapes = new List<string>();
        var seenPids = new HashSet<int>();
        var samples = 0;
        Thread.Sleep(3000);
        while (!task.IsCompleted && samples < 3)
        {
            var snap = ProcessSnapshot.Take();
            var root = snap.FirstOrDefault(p => p.ParentPid == Environment.ProcessId && string.Equals(p.ExePath, exe, StringComparison.OrdinalIgnoreCase));
            if (root is not null)
            {
                var tree = ProcessSnapshot.Descendants(snap, root.Pid);
                foreach (var pid in tree)
                {
                    seenPids.Add(pid);
                    var sid = ContainerHelper.AppContainerSidOf(pid);
                    if (!string.Equals(sid, Container.Sid.Value, StringComparison.OrdinalIgnoreCase))
                    {
                        var info = snap.FirstOrDefault(p => p.Pid == pid);
                        var alive = true;
                        try { Process.GetProcessById(pid).Dispose(); } catch { alive = false; }
                        if (alive) escapes.Add($"pid {pid} {info?.Name} token={ContainerHelper.ProcessToken(pid)}");
                    }
                }
                foreach (var t in WindowApi.VisibleWindowTitles(tree)) allWindows.Add(t);
            }
            samples++;
            Thread.Sleep(2500);
        }

        var r = task.Result;
        sampler.KillLeftovers();
        var output = r.Output.Replace("\r", " ").Replace("\n", " ").Trim();
        if (output.Length > 300) output = output[..300] + "...";
        return new GuiResult(r.TimedOut, r.ExitCode, output, Math.Max(seenPids.Count, sampler.Seen.Count), escapes.Count,
            allWindows.Count == 0 ? "none" : string.Join("; ", allWindows.Take(5)), escapes.Distinct().ToList());
    }

    public void Dispose()
    {
        for (var i = _grants.Count - 1; i >= 0; i--) _grants[i].Dispose();
        Container.Dispose();
        Ws.Dispose();
    }
}

// ======================================================================================================== helpers shared by program tests

internal static class CompatSupport
{
    public static string? Find(params string[] candidates)
    {
        var found = candidates.Where(File.Exists).ToList();
        return found.Count == 0 ? null : found[0];
    }

    public static string Sha(string path) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path)));

    // One second of a 440 Hz tone, 8 kHz mono 16-bit PCM.
    public static void WriteWav(string path)
    {
        const int rate = 8000;
        var samples = rate;
        using var fs = File.Create(path);
        using var w = new BinaryWriter(fs);
        w.Write(Encoding.ASCII.GetBytes("RIFF")); w.Write(36 + samples * 2); w.Write(Encoding.ASCII.GetBytes("WAVE"));
        w.Write(Encoding.ASCII.GetBytes("fmt ")); w.Write(16); w.Write((short)1); w.Write((short)1); w.Write(rate); w.Write(rate * 2); w.Write((short)2); w.Write((short)16);
        w.Write(Encoding.ASCII.GetBytes("data")); w.Write(samples * 2);
        for (var i = 0; i < samples; i++) w.Write((short)(Math.Sin(2 * Math.PI * 440 * i / rate) * 12000));
    }

    // (valid, description): RIFF/WAVE with a data chunk holding non-zero audio.
    public static (bool Valid, string Description) CheckWav(string path)
    {
        if (!File.Exists(path)) return (false, "no output file");
        var b = File.ReadAllBytes(path);
        if (b.Length < 44) return (false, $"output too small ({b.Length} bytes)");
        if (Encoding.ASCII.GetString(b, 0, 4) != "RIFF" || Encoding.ASCII.GetString(b, 8, 4) != "WAVE") return (false, "not a RIFF/WAVE file");
        var pos = 12;
        while (pos + 8 <= b.Length)
        {
            var id = Encoding.ASCII.GetString(b, pos, 4);
            var size = BitConverter.ToInt32(b, pos + 4);
            if (id == "data")
            {
                var available = Math.Min(size < 0 ? b.Length : size, b.Length - pos - 8);
                var nonZero = 0;
                for (var i = pos + 8; i < pos + 8 + available; i++) if (b[i] != 0) nonZero++;
                return (available >= 4000 && nonZero > 100, $"{available} data bytes, {nonZero} non-zero");
            }
            pos += 8 + Math.Max(size, 0);
        }
        return (false, "no data chunk");
    }

    // Suggested category from the rows of one program: a person confirms it in the analysis.
    public static string Suggest(IEnumerable<CompatRow> rows)
    {
        var functional = rows.Where(r => r.Result is "pass" or "fail").ToList();
        bool AllPass(string mode) => functional.Where(r => r.Mode == mode).All(r => r.Result == "pass") && functional.Any(r => r.Mode == mode);
        bool AnyPass(string mode) => functional.Any(r => r.Mode == mode && r.Result == "pass");
        if (AllPass("bare")) return "A (all checks pass with no pattern)";
        if (AllPass("pattern")) return "B (works only with the data-folder pattern)";
        if (AnyPass("pattern") || AnyPass("bare")) return "C (partial: see failing rows)";
        return "D (nothing works: see failing rows)";
    }

    public static string Table(IEnumerable<CompatRow> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine("| mode | check | result | evidence |");
        sb.AppendLine("|---|---|---|---|");
        foreach (var r in rows)
            sb.AppendLine($"| {r.Mode} | {r.Check} | {r.Result} | {r.Evidence.Replace("|", "/").Replace("\r", " ").Replace("\n", " ")} |");
        return sb.ToString();
    }

    public static string WriteReport(string file, string program, string? exe, List<CompatRow> rows, Dictionary<string, string> denied, string note)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Phase 2: {program}");
        sb.AppendLine();
        sb.AppendLine($"Generated {DateTime.UtcNow:u}.");
        if (exe is null)
        {
            sb.AppendLine("Category: E (not tested): the program was not found on this machine.");
        }
        else
        {
            sb.AppendLine($"Program: {exe} (product version {FileVersionInfo.GetVersionInfo(exe).ProductVersion}).");
            sb.AppendLine($"Suggested category (to be confirmed in the analysis): {Suggest(rows)}");
            sb.AppendLine();
            sb.AppendLine("Results: pass / fail = the function worked or not; not-measured = the control for it failed, so the row proves nothing; VIOLATION = enforcement was broken.");
            sb.AppendLine("bare = container with no extra grant; pattern = private data folder with APPDATA, LOCALAPPDATA, TEMP, TMP redirected to it.");
            sb.AppendLine();
            sb.Append(Table(rows));
            sb.AppendLine();
            foreach (var kv in denied) sb.AppendLine($"- Diagnosis ({kv.Key}): {kv.Value}");
        }
        if (note.Length > 0) { sb.AppendLine(); sb.AppendLine(note); }
        return FindingsReport.Write(file, sb.ToString());
    }

    public static string Trim(string s, int n = 220)
    {
        s = s.Replace("\r", " ").Replace("\n", " ").Trim();
        return s.Length <= n ? s : s[..n] + "...";
    }

    public static string DeniedSummary(string? csv, ContainerSampler sampler, IEnumerable<int> extraPids)
    {
        if (!DiagValidation.Result.Usable) return "diagnosis unavailable (the file trace did not pass validation): failure reasons are unconfirmed";
        if (csv is null) return "diagnosis unavailable (trace could not be decoded for this mode)";
        var pids = new HashSet<int>(sampler.Seen.Keys);
        foreach (var p in extraPids) pids.Add(p);
        var (denied, _, _, _) = DiagTrace.Parse(csv);
        var mine = denied.Where(d => pids.Contains(d.Pid)).GroupBy(d => d.Path, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count()).Take(15).Select(g => $"{g.Key} (x{g.Count()})").ToList();
        return mine.Count == 0 ? "no access-denied file opens by the program's processes were recorded" : "access denied on: " + string.Join("; ", mine);
    }
}
