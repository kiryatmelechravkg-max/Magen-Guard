// MgWfp: Phase 3 engine access from a .NET host (PowerShell 5.1 gets 0x32 on this machine).
//   state                      read-only: provider/sublayer state, filter dump summary
//   rollback [--execute]       list (default) or delete ONLY objects owned by our provider key
//   hold                       3.1: create DYNAMIC provider+sublayer (no filters), then wait (self-exit after 120 s)
//   watchdog <pid> <seconds>   3.1: after the delay run rollback; if objects remain, kill the held child <pid>
//   r-suite                    3.1: R1..R6 rollback proof, writes artifacts\findings\w31-rollback.md
// Creates NO filters. Never touches Windows Firewall, BFE, audit policy or any foreign provider.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Xml;

[StructLayout(LayoutKind.Sequential)] struct DisplayData0 { public IntPtr name; public IntPtr description; }
[StructLayout(LayoutKind.Sequential)] struct ByteBlob0 { public uint size; public IntPtr data; }
[StructLayout(LayoutKind.Sequential)] struct Provider0 { public Guid providerKey; public DisplayData0 displayData; public uint flags; public ByteBlob0 providerData; public IntPtr serviceName; }
[StructLayout(LayoutKind.Sequential)] struct SubLayer0 { public Guid subLayerKey; public DisplayData0 displayData; public ushort flags; public IntPtr providerKey; public ByteBlob0 providerData; public ushort weight; }
[StructLayout(LayoutKind.Sequential)] struct Session0 { public Guid sessionKey; public DisplayData0 displayData; public uint flags; public uint txnWaitTimeoutInMSec; public uint processId; public IntPtr sid; public IntPtr username; public int kernelMode; }

static class Fwp
{
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] public static extern uint FwpmEngineOpen0(string? server, uint authn, IntPtr ident, IntPtr session, out IntPtr h);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode, EntryPoint = "FwpmEngineOpen0")] public static extern uint FwpmEngineOpenS(string? server, uint authn, IntPtr ident, ref Session0 session, out IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionBegin0(IntPtr h, uint flags);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionCommit0(IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmTransactionAbort0(IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderAdd0(IntPtr h, ref Provider0 p, IntPtr sd);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerAdd0(IntPtr h, ref SubLayer0 s, IntPtr sd);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
    [DllImport("fwpuclnt.dll")] public static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteById0(IntPtr h, ulong id);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr h, ref Guid key);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr h, ref Guid key);
}

record State(string Provider, string Sublayer, int Total, int WithId, List<ulong> Ours, string KeyHash);

static class Program
{
    static readonly Guid ProviderKey = Guid.Parse("8ab45476-6864-4b0f-ab8a-6a6e4981a4d9");
    static readonly Guid SublayerKey = Guid.Parse("f85f17d7-7a5d-4afe-9e03-297ff96e36ec");
    const uint SessionFlagDynamic = 1;

    // ---------- engine ----------
    static IntPtr OpenEngine(bool dynamicSession)
    {
        uint rc = 1; IntPtr h = IntPtr.Zero;
        foreach (uint authn in new uint[] { 10, 0xFFFFFFFF })
        {
            if (dynamicSession)
            {
                var name = Marshal.StringToHGlobalUni("MagenGuard POC 3.1 dynamic session");
                try
                {
                    var s = new Session0 { flags = SessionFlagDynamic, displayData = new DisplayData0 { name = name } };
                    rc = Fwp.FwpmEngineOpenS(null, authn, IntPtr.Zero, ref s, out h);
                }
                finally { Marshal.FreeHGlobal(name); }
            }
            else rc = Fwp.FwpmEngineOpen0(null, authn, IntPtr.Zero, IntPtr.Zero, out h);
            if (rc == 0) return h;
        }
        throw new InvalidOperationException($"FwpmEngineOpen0 failed 0x{rc:X8}");
    }

    static void Check(uint rc, string what) { if (rc != 0) throw new InvalidOperationException($"{what} failed 0x{rc:X8}"); }

    // Dynamic provider + sublayer, NO filters. Caller decides commit/abort.
    static void CreateObjects(IntPtr h)
    {
        IntPtr pn = Marshal.StringToHGlobalUni("MagenGuard POC provider"), sn = Marshal.StringToHGlobalUni("MagenGuard POC sublayer");
        IntPtr pk = Marshal.AllocHGlobal(16); Marshal.Copy(ProviderKey.ToByteArray(), 0, pk, 16);
        try
        {
            var prov = new Provider0 { providerKey = ProviderKey, displayData = new DisplayData0 { name = pn }, flags = 0 };
            Check(Fwp.FwpmProviderAdd0(h, ref prov, IntPtr.Zero), "FwpmProviderAdd0");
            var sub = new SubLayer0 { subLayerKey = SublayerKey, displayData = new DisplayData0 { name = sn }, flags = 0, providerKey = pk, weight = 0x1000 };
            Check(Fwp.FwpmSubLayerAdd0(h, ref sub, IntPtr.Zero), "FwpmSubLayerAdd0");
        }
        finally { Marshal.FreeHGlobal(pn); Marshal.FreeHGlobal(sn); Marshal.FreeHGlobal(pk); }
    }

    static string Lookup(IntPtr engine, bool provider)
    {
        IntPtr p; Guid g = provider ? ProviderKey : SublayerKey;
        uint rc = provider ? Fwp.FwpmProviderGetByKey0(engine, ref g, out p) : Fwp.FwpmSubLayerGetByKey0(engine, ref g, out p);
        if (rc == 0) { Fwp.FwpmFreeMemory0(ref p); return "present"; }
        if (rc == 0x80320005 || rc == 0x80320007) return "absent";
        return $"error 0x{rc:X8}";
    }

    static State Probe(IntPtr engine)
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"mgwfp-{Guid.NewGuid():N}.xml");
        try
        {
            var psi = new ProcessStartInfo("netsh.exe", $"wfp show filters file=\"{tmp}\"") { RedirectStandardOutput = true, UseShellExecute = false };
            using (var pr = Process.Start(psi)!) { pr.StandardOutput.ReadToEnd(); pr.WaitForExit(); }
            var doc = new XmlDocument(); doc.Load(tmp);
            var items = doc.SelectNodes("//*[local-name()='filterKey']/parent::*")!;
            var ours = new List<ulong>(); var keys = new List<string>(); int withId = 0;
            foreach (XmlNode it in items)
            {
                var idN = it.SelectSingleNode("*[local-name()='filterId']");
                var pk = it.SelectSingleNode("*[local-name()='providerKey']");
                var fk = it.SelectSingleNode("*[local-name()='filterKey']");
                if (fk != null) keys.Add(fk.InnerText.Trim());
                if (idN != null) withId++;
                if (idN != null && pk != null && Guid.TryParse(pk.InnerText.Trim('{', '}'), out var g) && g == ProviderKey) ours.Add(ulong.Parse(idN.InnerText));
            }
            keys.Sort(StringComparer.Ordinal);
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", keys))))[..16];
            return new State(Lookup(engine, true), Lookup(engine, false), items.Count, withId, ours, hash);
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    static bool RollbackExecute(IntPtr engine)
    {
        var d = Probe(engine);
        foreach (var id in d.Ours) Console.WriteLine($"delete filter {id}: 0x{Fwp.FwpmFilterDeleteById0(engine, id):X8}");
        var sg = SublayerKey; Console.WriteLine($"delete sublayer: 0x{Fwp.FwpmSubLayerDeleteByKey0(engine, ref sg):X8}");
        var pg = ProviderKey; Console.WriteLine($"delete provider: 0x{Fwp.FwpmProviderDeleteByKey0(engine, ref pg):X8}");
        var a = Probe(engine);
        bool clean = a.Ours.Count == 0 && a.Provider == "absent" && a.Sublayer == "absent";
        Console.WriteLine($"after: filters_ours={a.Ours.Count} provider={a.Provider} sublayer={a.Sublayer} clean={clean}");
        return clean;
    }

    // ---------- child processes ----------
    sealed class Child
    {
        public Process P = null!; public StringBuilder Out = new(); public ManualResetEventSlim Ready = new(false);
        public string Text { get { lock (Out) return Out.ToString(); } }
    }

    static Child Spawn(params string[] args)
    {
        var self = Environment.ProcessPath!;
        var psi = new ProcessStartInfo(self) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        if (Path.GetFileNameWithoutExtension(self).Equals("dotnet", StringComparison.OrdinalIgnoreCase)) psi.ArgumentList.Add(typeof(Program).Assembly.Location);
        foreach (var a in args) psi.ArgumentList.Add(a);
        var c = new Child { P = new Process { StartInfo = psi } };
        DataReceivedEventHandler h = (_, e) => { if (e.Data == null) return; lock (c.Out) c.Out.AppendLine(e.Data); if (e.Data.StartsWith("READY")) c.Ready.Set(); };
        c.P.OutputDataReceived += h; c.P.ErrorDataReceived += h;
        c.P.Start(); c.P.BeginOutputReadLine(); c.P.BeginErrorReadLine();
        return c;
    }

    // Runs a child to completion. timedOut => result must be treated as NOT-MEASURED.
    static (int exit, string text, bool timedOut) RunChild(int timeoutMs, params string[] args)
    {
        var c = Spawn(args);
        if (!c.P.WaitForExit(timeoutMs)) { try { c.P.Kill(true); } catch { } return (-1, c.Text, true); }
        c.P.WaitForExit();
        return (c.P.ExitCode, c.Text, false);
    }

    static Dictionary<string, string> Kv(string text)
    {
        var d = new Dictionary<string, string>();
        foreach (var l in text.Split('\n')) { var t = l.Trim(); int i = t.IndexOf('='); if (i > 0 && !t.Contains(' ')) d[t[..i]] = t[(i + 1)..]; }
        foreach (var l in text.Split('\n')) { var t = l.Trim(); if (t.StartsWith("filters_total=")) foreach (var part in t.Split(' ')) { int i = part.IndexOf('='); if (i > 0) d[part[..i]] = part[(i + 1)..]; } }
        return d;
    }

    // Independent view: a separate process opens its own engine handle and reports.
    static State? ChildState(out string note)
    {
        var (exit, text, to) = RunChild(60000, "state");
        var kv = Kv(text);
        note = to ? "child timed out" : $"exit={exit}";
        if (to || !kv.TryGetValue("engine", out var e) || e != "open" || !kv.ContainsKey("provider") || !kv.ContainsKey("sublayer") || !kv.ContainsKey("filters_total") || !kv.ContainsKey("filters_ours") || !kv.ContainsKey("keyhash")) { note += "; unparsable: " + text.Replace("\r", "").Replace("\n", " | "); return null; }
        return new State(kv["provider"], kv["sublayer"], int.Parse(kv["filters_total"]), int.Parse(kv["filters_with_id"]), Enumerable.Repeat(0UL, int.Parse(kv["filters_ours"])).ToList(), kv["keyhash"]);
    }

    // ---------- suite ----------
    sealed record Result(string Id, string Title, bool Pass, List<string> Lines);
    static State? Baseline;

    static string Describe(State s) => $"provider={s.Provider} sublayer={s.Sublayer} filters={s.Total} ours={s.Ours.Count} keyhash={s.KeyHash}";

    // Clean = our objects absent, our filters 0, count back to baseline. Unmeasured (null) = failure.
    static bool IsClean(State? s, List<string> log, string view)
    {
        if (s == null) { log.Add($"{view}: NOT-MEASURED (counts as failure)"); return false; }
        bool ok = s.Provider == "absent" && s.Sublayer == "absent" && s.Ours.Count == 0 && s.Total == Baseline!.Total;
        log.Add($"{view}: {Describe(s)} -> {(ok ? "clean" : "NOT CLEAN")}" + (s.KeyHash != Baseline!.KeyHash ? " [note: full filter set differs from baseline - foreign change, review]" : ""));
        return ok;
    }

    static bool IsPresent(State? s, List<string> log, string view)
    {
        if (s == null) { log.Add($"{view}: NOT-MEASURED (counts as failure)"); return false; }
        bool ok = s.Provider == "present" && s.Sublayer == "present" && s.Total == Baseline!.Total && s.Ours.Count == 0;
        log.Add($"{view}: {Describe(s)} -> {(ok ? "objects present, zero filters" : "UNEXPECTED")}");
        return ok;
    }

    // Wait until the independent view is clean (dynamic cleanup may lag a moment). Records elapsed time.
    static bool WaitClean(List<string> log, string view, int tries = 10)
    {
        var sw = Stopwatch.StartNew(); State? last = null; string note = "";
        for (int i = 0; i < tries; i++)
        {
            last = ChildState(out note);
            if (last != null && last.Provider == "absent" && last.Sublayer == "absent" && last.Ours.Count == 0 && last.Total == Baseline!.Total) break;
            Thread.Sleep(1000);
        }
        var ok = IsClean(last, log, view);
        log.Add($"  (independent view settled after {sw.Elapsed.TotalSeconds:F1} s; {note})");
        return ok;
    }

    static string RepoRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d != null && !File.Exists(Path.Combine(d.FullName, "tools", "wfp-rollback.ps1"))) d = d.Parent;
        return d?.FullName ?? throw new InvalidOperationException("repo root not found");
    }

    static Child? StartHold(List<string> log)
    {
        var c = Spawn("hold");
        if (!c.Ready.Wait(30000)) { log.Add("hold child did not become READY: " + c.Text.Replace("\r", "").Replace("\n", " | ")); try { c.P.Kill(true); } catch { } return null; }
        log.Add($"hold child pid {c.P.Id}: READY");
        return c;
    }

    static void KillHold(Child? c) { if (c == null) return; try { if (!c.P.HasExited) c.P.Kill(true); c.P.WaitForExit(10000); } catch { } }

    static int Suite()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Run from an elevated PowerShell."); return 2; }
        Console.WriteLine("3.1 rollback proof. Dynamic provider+sublayer only, NO filters.");
        Console.WriteLine(@"EMERGENCY COMMAND: powershell -File .\tools\wfp-rollback.ps1 -Execute   (a reboot also removes every dynamic object)");
        var results = new List<Result>(); var holds = new List<Child>();
        var pre = new List<string>();
        Baseline = ChildState(out var bn);
        if (Baseline == null || Baseline.Provider != "absent" || Baseline.Sublayer != "absent" || Baseline.Ours.Count != 0) { Console.WriteLine("Baseline is not clean or not measurable - stopping, nothing created. " + bn); return 1; }
        Console.WriteLine($"Baseline: {Describe(Baseline)}" + (Baseline.Total != 1030 ? $"  (NOTE: differs from the 1030 seen in 3.0)" : ""));

        void Run(string id, string title, Func<List<string>, bool> body)
        {
            var log = new List<string>(); bool pass;
            Console.WriteLine($"--- {id} {title}");
            try { pass = body(log); } catch (Exception ex) { log.Add("EXCEPTION: " + ex.Message); pass = false; }
            foreach (var l in log) Console.WriteLine("   " + l);
            Console.WriteLine($"   => {(pass ? "PASS" : "FAIL")}");
            results.Add(new Result(id, title, pass, log));
        }

        try
        {
            Run("R1", "clean: create, verify, close handle", log =>
            {
                bool ok;
                using (var e = new Eng(true))
                {
                    Check(Fwp.FwpmTransactionBegin0(e.H, 0), "begin"); CreateObjects(e.H); Check(Fwp.FwpmTransactionCommit0(e.H), "commit");
                    log.Add($"creator view: provider={Lookup(e.H, true)} sublayer={Lookup(e.H, false)}");
                    ok = IsPresent(ChildState(out _), log, "independent view while open");
                }
                return WaitClean(log, "independent view after close") && ok;
            });

            Run("R2", "transaction abort", log =>
            {
                using (var e = new Eng(true))
                {
                    Check(Fwp.FwpmTransactionBegin0(e.H, 0), "begin"); CreateObjects(e.H);
                    Check(Fwp.FwpmTransactionAbort0(e.H), "abort");
                    log.Add($"creator view after abort: provider={Lookup(e.H, true)} sublayer={Lookup(e.H, false)}");
                    if (Lookup(e.H, true) != "absent" || Lookup(e.H, false) != "absent") return false;
                    log.Add("(visibility from another session DURING the open transaction is not measured: it could block on the transaction lock)");
                    return IsClean(ChildState(out _), log, "independent view after abort (handle still open)");
                }
            });

            Run("R3", "hard kill of the creating process", log =>
            {
                var h = StartHold(log); if (h == null) return false; holds.Add(h);
                bool ok = IsPresent(ChildState(out _), log, "independent view before kill");
                h.P.Kill(true); log.Add(h.P.WaitForExit(10000) ? "child killed" : "child did not exit");
                return WaitClean(log, "independent view after kill") && ok;
            });

            Run("R4", "hung process + watchdog (30 s)", log =>
            {
                var h = StartHold(log); if (h == null) return false; holds.Add(h);
                bool ok = IsPresent(ChildState(out _), log, "independent view before watchdog");
                var w = Spawn("watchdog", h.P.Id.ToString(), "30");
                bool done = w.P.WaitForExit(90000);
                if (!done) { try { w.P.Kill(true); } catch { } }
                else w.P.WaitForExit();
                log.Add("watchdog output: " + w.Text.Replace("\r", "").Replace("\n", " | "));
                log.Add($"watchdog exit={(done ? w.P.ExitCode.ToString() : "timeout")}");
                bool clean = WaitClean(log, "independent view after watchdog");
                KillHold(h);
                return ok && done && w.P.ExitCode == 0 && clean;
            });

            Run("R5", "manual emergency command while a process holds the objects", log =>
            {
                var h = StartHold(log); if (h == null) return false; holds.Add(h);
                bool ok = IsPresent(ChildState(out _), log, "independent view before manual rollback");
                var (lx, lt, lto) = RunChild(60000, "rollback");
                log.Add($"list mode exit={lx}: " + lt.Replace("\r", "").Replace("\n", " | "));
                bool listed = !lto && lt.Contains("provider=present") && lt.Contains("sublayer=present") && lt.Contains("LIST ONLY");
                var root = RepoRoot();
                var psi = new ProcessStartInfo("powershell.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
                foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", Path.Combine(root, "tools", "wfp-rollback.ps1"), "-Execute" }) psi.ArgumentList.Add(a);
                psi.Environment["MG_NOBUILD"] = "1";
                using var pr = Process.Start(psi)!;
                var so = pr.StandardOutput.ReadToEndAsync(); var se = pr.StandardError.ReadToEndAsync();
                bool fin = pr.WaitForExit(90000); if (!fin) { try { pr.Kill(true); } catch { } }
                log.Add($"wfp-rollback.ps1 -Execute exit={(fin ? pr.ExitCode.ToString() : "timeout")}: " + (so.Result + se.Result).Replace("\r", "").Replace("\n", " | "));
                bool clean = WaitClean(log, "independent view after manual rollback (holder still alive)");
                log.Add(h.P.HasExited ? "holder already exited" : "holder still alive after manual rollback");
                KillHold(h);
                return ok && listed && fin && pr.ExitCode == 0 && clean;
            });

            Run("R6", "idempotence: rollback with nothing to remove", log =>
            {
                var (x, t, to) = RunChild(60000, "rollback", "--execute");
                log.Add($"exit={x}: " + t.Replace("\r", "").Replace("\n", " | "));
                return !to && x == 0 && t.Contains("clean=True") && WaitClean(log, "independent view");
            });
        }
        finally
        {
            foreach (var h in holds) KillHold(h);
            try { using var e = new Eng(false); Console.WriteLine("final safety rollback:"); RollbackExecute(e.H); } catch (Exception ex) { Console.WriteLine("final safety rollback failed: " + ex.Message); }
        }

        var fl = new List<string>(); bool finalClean = WaitClean(fl, "FINAL independent view");
        foreach (var l in fl) Console.WriteLine(l);
        bool all = results.All(r => r.Pass) && finalClean;
        var md = new List<string> { "# 3.1 - rollback proof (dynamic provider+sublayer, no filters)", "", $"Verdict: **{(all ? "PASS" : "FAIL")}**", $"Baseline: {Describe(Baseline!)}", "", "| case | result |", "|---|---|" };
        foreach (var r in results) md.Add($"| {r.Id} {r.Title} | {(r.Pass ? "PASS" : "FAIL")} |");
        md.Add($"| FINAL state clean | {(finalClean ? "PASS" : "FAIL")} |"); md.Add("");
        foreach (var r in results) { md.Add($"## {r.Id} {r.Title}: {(r.Pass ? "PASS" : "FAIL")}"); foreach (var l in r.Lines) md.Add("- " + l); md.Add(""); }
        md.Add("## FINAL"); foreach (var l in fl) md.Add("- " + l);
        md.Add(""); md.Add("No filter was created. Windows Firewall, BFE and audit policy were not touched.");
        var dir = Path.Combine(RepoRoot(), "artifacts", "findings"); Directory.CreateDirectory(dir);
        File.WriteAllLines(Path.Combine(dir, "w31-rollback.md"), md);
        Console.WriteLine($"\nVerdict: {(all ? "PASS" : "FAIL")}   Report: {Path.Combine(dir, "w31-rollback.md")}");
        return all ? 0 : 1;
    }

    sealed class Eng : IDisposable { public IntPtr H; public Eng(bool dyn) { H = OpenEngine(dyn); } public void Dispose() { if (H != IntPtr.Zero) Fwp.FwpmEngineClose0(H); H = IntPtr.Zero; } }

    // ---------- entry ----------
    static int Main(string[] args)
    {
        string cmd = args.Length > 0 ? args[0] : "state";
        try
        {
            switch (cmd)
            {
                case "r-suite": return Suite();
                case "hold":
                {
                    using var e = new Eng(true);
                    Check(Fwp.FwpmTransactionBegin0(e.H, 0), "begin"); CreateObjects(e.H); Check(Fwp.FwpmTransactionCommit0(e.H), "commit");
                    Console.WriteLine($"READY pid={Environment.ProcessId}"); Console.Out.Flush();
                    Thread.Sleep(120000); // safety: exits by itself; dynamic objects vanish on exit
                    return 0;
                }
                case "watchdog":
                {
                    int pid = int.Parse(args[1]); int secs = int.Parse(args[2]);
                    Thread.Sleep(secs * 1000);
                    using var e = new Eng(false);
                    Console.WriteLine("watchdog: running rollback");
                    RollbackExecute(e.H);
                    var s = Probe(e.H);
                    if (s.Provider == "absent" && s.Sublayer == "absent") { Console.WriteLine("route=delete-ok"); return 0; }
                    Console.WriteLine("watchdog: objects remain after delete; killing held child");
                    try { var p = Process.GetProcessById(pid); if (p.ProcessName.Contains("dotnet", StringComparison.OrdinalIgnoreCase) || p.ProcessName.Contains("MgWfp", StringComparison.OrdinalIgnoreCase)) { p.Kill(true); p.WaitForExit(10000); } } catch (Exception ex) { Console.WriteLine("kill failed: " + ex.Message); }
                    Thread.Sleep(2000);
                    s = Probe(e.H);
                    Console.WriteLine($"route=killed provider={s.Provider} sublayer={s.Sublayer}");
                    return (s.Provider == "absent" && s.Sublayer == "absent") ? 0 : 1;
                }
                default:
                {
                    bool execute = args.Contains("--execute");
                    using var e = new Eng(false);
                    Console.WriteLine("engine=open");
                    var d = Probe(e.H);
                    Console.WriteLine($"provider={d.Provider}"); Console.WriteLine($"sublayer={d.Sublayer}");
                    Console.WriteLine($"filters_total={d.Total} filters_with_id={d.WithId} filters_ours={d.Ours.Count}");
                    Console.WriteLine($"keyhash={d.KeyHash}");
                    if (cmd == "rollback" && execute) return RollbackExecute(e.H) ? 0 : 1;
                    if (cmd == "rollback") Console.WriteLine("LIST ONLY (no --execute). Nothing changed.");
                    bool clean = d.Ours.Count == 0 && d.Provider == "absent" && d.Sublayer == "absent";
                    Console.WriteLine($"clean={clean}");
                    return clean ? 0 : 1;
                }
            }
        }
        catch (Exception ex) { Console.WriteLine("engine=FAILED " + ex.Message); return 3; }
    }
}
