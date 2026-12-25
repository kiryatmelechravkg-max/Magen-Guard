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
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineGetOption0(IntPtr h, uint option, out IntPtr value);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterAdd0(IntPtr h, ref Filter0 f, IntPtr sd, out ulong id);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterGetById0(IntPtr h, ulong id, out IntPtr f);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] public static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr blob);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint QueryDosDevice(string name, StringBuilder buf, uint max);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteById0(IntPtr h, ulong id);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr h, ref Guid key);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr h, ref Guid key);
}

[StructLayout(LayoutKind.Sequential)] struct FwpValue0 { public uint type; public ulong value; }
[StructLayout(LayoutKind.Sequential)] struct FilterCondition0 { public Guid fieldKey; public uint matchType; public FwpValue0 conditionValue; }
[StructLayout(LayoutKind.Sequential)] struct Action0 { public uint type; public Guid guid; }
[StructLayout(LayoutKind.Sequential)] struct RawCtx0 { public ulong a; public ulong b; }
[StructLayout(LayoutKind.Sequential)] struct Filter0
{
    public Guid filterKey; public DisplayData0 displayData; public uint flags; public IntPtr providerKey; public ByteBlob0 providerData;
    public Guid layerKey; public Guid subLayerKey; public FwpValue0 weight; public uint numFilterConditions; public IntPtr filterCondition;
    public Action0 action; public RawCtx0 ctx; public IntPtr reserved; public ulong filterId; public FwpValue0 effectiveWeight;
}

record FEntry(string Key, string Provider, string Layer, string Name);
record State(string Provider, string Sublayer, int Total, int WithId, List<ulong> Ours, string KeyHash);

static partial class Program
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
    static bool IsClean(State? s, List<string> log, string view, bool strict = false)
    {
        if (s == null) { log.Add($"{view}: NOT-MEASURED (counts as failure)"); return false; }
        bool ok = s.Provider == "absent" && s.Sublayer == "absent" && s.Ours.Count == 0 && s.Total == Baseline!.Total;
        bool hashDiff = s.KeyHash != Baseline!.KeyHash;
        if (strict && hashDiff) ok = false;
        log.Add($"{view}: {Describe(s)} -> {(ok ? "clean" : "NOT CLEAN")}" + (hashDiff ? (strict ? " [keyhash differs from baseline: the full filter set changed; not attributed to us (ours=0)]" : " [note: full filter set differs from baseline - foreign change, review]") : ""));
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
    static bool WaitClean(List<string> log, string view, int tries = 10, bool strict = false)
    {
        var sw = Stopwatch.StartNew(); State? last = null; string note = "";
        for (int i = 0; i < tries; i++)
        {
            last = ChildState(out note);
            if (last != null && last.Provider == "absent" && last.Sublayer == "absent" && last.Ours.Count == 0 && last.Total == Baseline!.Total && (!strict || last.KeyHash == Baseline!.KeyHash)) break;
            Thread.Sleep(1000);
        }
        var ok = IsClean(last, log, view, strict);
        log.Add($"  (independent view settled after {sw.Elapsed.TotalSeconds:F1} s; {note})");
        return ok;
    }

    static string RepoRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d != null && !File.Exists(Path.Combine(d.FullName, "tools", "wfp-rollback.ps1"))) d = d.Parent;
        return d?.FullName ?? throw new InvalidOperationException("repo root not found");
    }

    static Child? StartHold(List<string> log, string cmd = "hold")
    {
        var c = Spawn(cmd);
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

    // ---------- 3.1b: canary filter (PERMIT only, can never match) ----------
    const uint ActionPermit = 0x1002;   // FWP_ACTION_PERMIT. There is deliberately NO constant for block in this program.
    static readonly Guid LayerConnectV4 = Guid.Parse("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    static readonly Guid CondAppId = Guid.Parse("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static readonly Guid CondRemoteAddr = Guid.Parse("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    static readonly Guid CondRemotePort = Guid.Parse("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    static readonly Guid CanaryKey = Guid.Parse("27fdf865-acac-4bd8-9c50-1aa8a3cf4765");
    const string CanaryDirName = "mg-test-canary-nonexistent";
    const ushort CanaryPort = 1; // IANA well-known port 1 (tcpmux), not used on Windows

    static string CanaryDosPath() => Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, CanaryDirName, "no-such-program.exe");

    // Creates ONE filter: action PERMIT, layer ALE_AUTH_CONNECT_V4, our sublayer+provider,
    // conditions: app id of a file that does not exist AND remote address 127.0.0.1 AND remote port 1. Must run in a dynamic session.
    static ulong CreateCanaryFilter(IntPtr h, List<string>? log)
    {
        var dos = CanaryDosPath();
        if (File.Exists(dos) || Directory.Exists(Path.GetDirectoryName(dos))) throw new InvalidOperationException("canary path unexpectedly exists: " + dos);
        var frees = new List<IntPtr>(); IntPtr apiBlob = IntPtr.Zero;
        try
        {
            IntPtr blobPtr; uint rc = Fwp.FwpmGetAppIdFromFileName0(dos, out apiBlob);
            if (rc == 0 && apiBlob != IntPtr.Zero) { blobPtr = apiBlob; log?.Add("app id route: FwpmGetAppIdFromFileName0"); }
            else
            {
                apiBlob = IntPtr.Zero;
                var drive = dos[..2]; var sb = new StringBuilder(1024);
                if (Fwp.QueryDosDevice(drive, sb, 1024) == 0) throw new InvalidOperationException("QueryDosDevice failed");
                var dev = sb.ToString().Split('\0')[0];
                var nt = (dev + dos[2..]).ToLowerInvariant();
                var bytes = Encoding.Unicode.GetBytes(nt + "\0");
                var data = Marshal.AllocHGlobal(bytes.Length); frees.Add(data); Marshal.Copy(bytes, 0, data, bytes.Length);
                blobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<ByteBlob0>()); frees.Add(blobPtr);
                Marshal.StructureToPtr(new ByteBlob0 { size = (uint)bytes.Length, data = data }, blobPtr, false);
                log?.Add($"app id route: manual NT path ({nt}); FwpmGetAppIdFromFileName0 returned 0x{rc:X8}");
            }
            int csz = Marshal.SizeOf<FilterCondition0>();
            var conds = Marshal.AllocHGlobal(csz * 3); frees.Add(conds);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = CondAppId, matchType = 0, conditionValue = new FwpValue0 { type = 12, value = (ulong)(long)blobPtr } }, conds, false);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = CondRemoteAddr, matchType = 0, conditionValue = new FwpValue0 { type = 3, value = 0x7F000001 } }, conds + csz, false);
            Marshal.StructureToPtr(new FilterCondition0 { fieldKey = CondRemotePort, matchType = 0, conditionValue = new FwpValue0 { type = 2, value = CanaryPort } }, conds + 2 * csz, false);
            var pk = Marshal.AllocHGlobal(16); frees.Add(pk); Marshal.Copy(ProviderKey.ToByteArray(), 0, pk, 16);
            var nm = Marshal.StringToHGlobalUni("MagenGuard POC canary (PERMIT, can never match)"); frees.Add(nm);
            var f = new Filter0
            {
                filterKey = CanaryKey, displayData = new DisplayData0 { name = nm }, flags = 0, providerKey = pk,
                layerKey = LayerConnectV4, subLayerKey = SublayerKey, weight = new FwpValue0 { type = 0 },
                numFilterConditions = 3, filterCondition = conds, action = new Action0 { type = ActionPermit }
            };
            if (f.action.type != ActionPermit) throw new InvalidOperationException("only PERMIT is allowed");
            Check(Fwp.FwpmFilterAdd0(h, ref f, IntPtr.Zero, out var id), "FwpmFilterAdd0");
            return id;
        }
        finally
        {
            foreach (var p in frees) Marshal.FreeHGlobal(p);
            if (apiBlob != IntPtr.Zero) Fwp.FwpmFreeMemory0(ref apiBlob);
        }
    }

    // Reads the filter back from the engine and checks that it is exactly what we meant to create.
    static (bool ok, string text) InspectFilter(IntPtr h, ulong id)
    {
        uint rc = Fwp.FwpmFilterGetById0(h, id, out var p);
        if (rc != 0) return (false, $"id={id} GetById failed 0x{rc:X8}");
        try
        {
            var f = Marshal.PtrToStructure<Filter0>(p); var parts = new List<string>(); bool ok = true;
            bool Chk(bool c, string label) { ok &= c; parts.Add($"{label}={(c ? "ok" : "BAD")}"); return c; }
            parts.Add($"action=0x{f.action.type:X}");
            Chk(f.action.type == ActionPermit, "permit");
            Chk(f.layerKey == LayerConnectV4, "layer");
            Chk(f.subLayerKey == SublayerKey, "sublayer");
            Chk(f.providerKey != IntPtr.Zero && Marshal.PtrToStructure<Guid>(f.providerKey) == ProviderKey, "provider");
            Chk((f.flags & 1) == 0, "non-persistent");
            Chk(f.numFilterConditions == 3, "3 conditions");
            if (f.numFilterConditions == 3)
            {
                int csz = Marshal.SizeOf<FilterCondition0>(); var d = new Dictionary<Guid, FilterCondition0>();
                for (int i = 0; i < 3; i++) { var c = Marshal.PtrToStructure<FilterCondition0>(f.filterCondition + i * csz); d[c.fieldKey] = c; }
                Chk(d.TryGetValue(CondRemoteAddr, out var a) && a.matchType == 0 && a.conditionValue.type == 3 && (uint)a.conditionValue.value == 0x7F000001, "remote=127.0.0.1");
                Chk(d.TryGetValue(CondRemotePort, out var po) && po.matchType == 0 && po.conditionValue.type == 2 && (ushort)po.conditionValue.value == CanaryPort, $"port={CanaryPort}");
                bool appOk = false; string appStr = "?";
                if (d.TryGetValue(CondAppId, out var ap) && ap.conditionValue.type == 12)
                {
                    var blob = Marshal.PtrToStructure<ByteBlob0>((IntPtr)(long)ap.conditionValue.value);
                    appStr = Marshal.PtrToStringUni(blob.data) ?? "?";
                    appOk = appStr.Contains(CanaryDirName, StringComparison.OrdinalIgnoreCase) && appStr.EndsWith("no-such-program.exe", StringComparison.OrdinalIgnoreCase);
                }
                Chk(appOk, "appid=nonexistent file"); parts.Add($"appid='{appStr}'");
            }
            return (ok, $"id={id} " + string.Join(" ", parts));
        }
        finally { Fwp.FwpmFreeMemory0(ref p); }
    }

    // ---------- filter-count difference analysis (read only, evidence only, no attribution) ----------
    static void DumpTo(string file)
    {
        var psi = new ProcessStartInfo("netsh.exe", $"wfp show filters file=\"{file}\"") { RedirectStandardOutput = true, UseShellExecute = false };
        using var pr = Process.Start(psi)!; pr.StandardOutput.ReadToEnd(); pr.WaitForExit();
    }

    static Dictionary<string, FEntry> LoadDump(string file)
    {
        var doc = new XmlDocument(); doc.Load(file); var d = new Dictionary<string, FEntry>();
        foreach (XmlNode it in doc.SelectNodes("//*[local-name()='filterKey']/parent::*")!)
        {
            string T(string n) => it.SelectSingleNode("*[local-name()='" + n + "']")?.InnerText.Trim() ?? "";
            var name = it.SelectSingleNode("*[local-name()='displayData']/*[local-name()='name']")?.InnerText.Trim() ?? "";
            var k = T("filterKey");
            d[k] = new FEntry(k, T("providerKey").Trim('{', '}').ToLowerInvariant(), T("layerKey").Trim('{', '}').ToLowerInvariant(), name);
        }
        return d;
    }

    static List<string> Analyze(string? oldPath)
    {
        var o = new List<string>();
        var root = RepoRoot(); var cur = Path.Combine(root, "artifacts", "wfp", "w31b-current-filters.xml");
        Directory.CreateDirectory(Path.GetDirectoryName(cur)!); DumpTo(cur);
        var now = LoadDump(cur);
        var boot = DateTime.Now - TimeSpan.FromMilliseconds(Environment.TickCount64);
        o.Add($"now: {DateTime.Now:yyyy-MM-dd HH:mm:ss}; last boot (approx, from uptime): {boot:yyyy-MM-dd HH:mm:ss}");
        o.Add("network interfaces that are Up: " + string.Join("; ", System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up).Select(n => $"{n.Name} [{n.NetworkInterfaceType}]")));
        o.Add($"current dump: {now.Count} filters");
        string Grp(IEnumerable<FEntry> es, Func<FEntry, string> key, int top) => string.Join(", ", es.GroupBy(key).OrderByDescending(g => g.Count()).Take(top).Select(g => $"{(g.Key == "" ? "(none)" : g.Key)}={g.Count()}"));
        o.Add("current per providerKey (top 8): " + Grp(now.Values, e => e.Provider, 8));
        if (oldPath == null || !File.Exists(oldPath)) { o.Add("old dump not found: comparison with 3.0 not possible (NOT-MEASURED)"); return o; }
        var old = LoadDump(oldPath);
        o.Add($"3.0 dump file {oldPath}: {old.Count} filters; file written {File.GetLastWriteTime(oldPath):yyyy-MM-dd HH:mm:ss}");
        var added = now.Values.Where(e => !old.ContainsKey(e.Key)).ToList(); var removed = old.Values.Where(e => !now.ContainsKey(e.Key)).ToList();
        o.Add($"added since 3.0 dump: {added.Count}; removed: {removed.Count}; unchanged keys: {now.Count - added.Count}");
        o.Add("added per providerKey: " + Grp(added, e => e.Provider, 8));
        o.Add("added per layerKey (top 6): " + Grp(added, e => e.Layer, 6));
        o.Add("removed per providerKey: " + Grp(removed, e => e.Provider, 8));
        foreach (var g in added.GroupBy(e => e.Provider).OrderByDescending(g => g.Count()).Take(3))
            o.Add($"sample names of added filters, provider {(g.Key == "" ? "(none)" : g.Key)}: " + string.Join(" | ", g.Select(e => e.Name).Distinct().Take(6)));
        o.Add("These are measurements only. They do not establish who or what added the filters.");
        return o;
    }

    static int SuiteB()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Run from an elevated PowerShell."); return 2; }
        Console.WriteLine("3.1b canary filter proof. ONE filter, action PERMIT, never matches. Dynamic session, our sublayer. No Block filter.");
        Console.WriteLine(@"EMERGENCY COMMAND: powershell -File .\tools\wfp-rollback.ps1 -Execute   (a reboot also removes every dynamic object)");
        var results = new List<Result>(); var holds = new List<Child>();
        var delta = Analyze(Path.Combine(RepoRoot(), "artifacts", "wfp", "baseline-filters.xml"));
        Console.WriteLine("Filter-count context:"); foreach (var l in delta) Console.WriteLine("  " + l);
        Baseline = ChildState(out var bn); Thread.Sleep(5000); var b2 = ChildState(out _);
        if (Baseline == null || b2 == null || Baseline.Provider != "absent" || Baseline.Sublayer != "absent" || Baseline.Ours.Count != 0) { Console.WriteLine("Baseline is not clean or not measurable - stopping, nothing created. " + bn); return 1; }
        if (b2.KeyHash != Baseline.KeyHash || b2.Total != Baseline.Total) { Console.WriteLine($"Baseline not stable over 5 s ({Describe(Baseline)} vs {Describe(b2)}) - hash comparisons would be meaningless. Stopping, nothing created."); return 1; }
        Console.WriteLine($"Baseline (stable over 5 s): {Describe(Baseline)}");

        void Run(string id, string title, Func<List<string>, bool> body)
        {
            var log = new List<string>(); bool pass;
            Console.WriteLine($"--- {id} {title}");
            try { pass = body(log); } catch (Exception ex) { log.Add("EXCEPTION: " + ex.Message); pass = false; }
            foreach (var l in log) Console.WriteLine("   " + l);
            Console.WriteLine($"   => {(pass ? "PASS" : "FAIL")}");
            results.Add(new Result(id, title, pass, log));
            if (!pass) throw new StopSuite();
        }

        bool PresentWithCanary(List<string> log, string view)
        {
            var s = ChildState(out var note);
            if (s == null) { log.Add($"{view}: NOT-MEASURED ({note})"); return false; }
            bool ok = s.Provider == "present" && s.Sublayer == "present" && s.Ours.Count == 1 && s.Total == Baseline!.Total + 1;
            log.Add($"{view}: {Describe(s)} -> {(ok ? "provider+sublayer present, exactly 1 filter of ours, total = baseline + 1" : "UNEXPECTED")}");
            return ok;
        }
        bool InspectOk(List<string> log)
        {
            var (x, t, to) = RunChild(60000, "inspect"); var kv = Kv(t);
            log.Add("inspect: " + t.Replace("\r", "").Replace("\n", " | "));
            return !to && kv.TryGetValue("canary_count", out var c) && c == "1" && kv.TryGetValue("canary_ok", out var k) && k == "True";
        }

        try
        {
            Run("B1", "create canary, identify by provider, delete by id from ANOTHER session", log =>
            {
                var h = StartHold(log, "hold-canary"); if (h == null) return false; holds.Add(h);
                bool ok = PresentWithCanary(log, "independent view while held");
                ok &= InspectOk(log);
                var (lx, lt, lto) = RunChild(60000, "rollback");
                log.Add($"list mode exit={lx}: " + lt.Replace("\r", "").Replace("\n", " | "));
                ok &= !lto && lt.Contains("filters_ours=1");
                var (ex, et, eto) = RunChild(60000, "rollback", "--execute");
                log.Add($"execute exit={ex}: " + et.Replace("\r", "").Replace("\n", " | "));
                bool deletedById = !eto && ex == 0 && System.Text.RegularExpressions.Regex.IsMatch(et, @"delete filter \d+: 0x00000000") && et.Contains("clean=True");
                log.Add($"filter deleted by id from another session: {deletedById}");
                bool clean = WaitClean(log, "independent view after delete (holder still alive)", 10, true);
                KillHold(h);
                bool clean2 = WaitClean(log, "independent view after holder killed", 10, true);
                return ok && deletedById && clean && clean2;
            });

            Run("B2a", "Abort after provider+sublayer+filter were added", log =>
            {
                using var e = new Eng(true);
                Check(Fwp.FwpmTransactionBegin0(e.H, 0), "begin"); CreateObjects(e.H);
                var id = CreateCanaryFilter(e.H, log);
                var (iok, itext) = InspectFilter(e.H, id); log.Add("inside transaction: " + itext);
                Check(Fwp.FwpmTransactionAbort0(e.H), "abort");
                uint rc = Fwp.FwpmFilterGetById0(e.H, id, out var p); if (rc == 0) Fwp.FwpmFreeMemory0(ref p);
                log.Add($"creator view after abort: filter lookup 0x{rc:X8} (0x80320003 = not found), provider={Lookup(e.H, true)} sublayer={Lookup(e.H, false)}");
                bool gone = rc == 0x80320003 && Lookup(e.H, true) == "absent" && Lookup(e.H, false) == "absent";
                return iok && gone && IsClean(ChildState(out _), log, "independent view after abort (handle still open)", true);
            });

            Run("B2b", "Abort after provider+sublayer, before the filter", log =>
            {
                using var e = new Eng(true);
                Check(Fwp.FwpmTransactionBegin0(e.H, 0), "begin"); CreateObjects(e.H);
                Check(Fwp.FwpmTransactionAbort0(e.H), "abort");
                log.Add($"creator view after abort: provider={Lookup(e.H, true)} sublayer={Lookup(e.H, false)}");
                return Lookup(e.H, true) == "absent" && Lookup(e.H, false) == "absent" && IsClean(ChildState(out _), log, "independent view after abort (handle still open)", true);
            });

            Run("B3", "hard kill of the process holding the canary", log =>
            {
                var h = StartHold(log, "hold-canary"); if (h == null) return false; holds.Add(h);
                bool ok = PresentWithCanary(log, "independent view before kill");
                h.P.Kill(true); log.Add(h.P.WaitForExit(10000) ? "child killed" : "child did not exit");
                return WaitClean(log, "independent view after kill", 10, true) && ok;
            });

            Run("B4", "idempotence: rollback with nothing to remove", log =>
            {
                var (x, t, to) = RunChild(60000, "rollback", "--execute");
                log.Add($"exit={x}: " + t.Replace("\r", "").Replace("\n", " | "));
                return !to && x == 0 && t.Contains("clean=True") && WaitClean(log, "independent view", 10, true);
            });
        }
        catch (StopSuite) { Console.WriteLine("A case failed: stopping. No further case was run."); }
        finally
        {
            foreach (var h in holds) KillHold(h);
            try { using var e = new Eng(false); Console.WriteLine("final safety rollback:"); RollbackExecute(e.H); } catch (Exception ex) { Console.WriteLine("final safety rollback failed: " + ex.Message); }
        }

        var fl = new List<string>(); bool finalClean = WaitClean(fl, "FINAL independent view", 10, true);
        foreach (var l in fl) Console.WriteLine(l);
        // Cases that must have run: B1, B2a, B2b, B3, B4. A stopped suite has fewer results and therefore fails.
        const int ExpectedCases = 5;
        bool all = results.Count == ExpectedCases && results.All(r => r.Pass) && finalClean;
        var md = new List<string> { "# 3.1b - canary filter proof (ONE filter, PERMIT only, can never match)", "", $"Verdict: **{(all ? "PASS" : "FAIL")}**", $"Baseline (stable over 5 s): {Describe(Baseline!)}", "", "| case | result |", "|---|---|" };
        foreach (var r in results) md.Add($"| {r.Id} {r.Title} | {(r.Pass ? "PASS" : "FAIL")} |");
        md.Add($"| FINAL state clean (hash = baseline) | {(finalClean ? "PASS" : "FAIL")} |"); md.Add("");
        foreach (var r in results) { md.Add($"## {r.Id} {r.Title}: {(r.Pass ? "PASS" : "FAIL")}"); foreach (var l in r.Lines) md.Add("- " + l); md.Add(""); }
        md.Add("## FINAL"); foreach (var l in fl) md.Add("- " + l);
        md.Add(""); md.Add("## Filter count context (3.0 dump vs now) - measurements only, no attribution"); foreach (var l in delta) md.Add("- " + l);
        md.Add(""); md.Add("Only a PERMIT filter was created (never a Block filter), in a dynamic session, in our own sublayer. Windows Firewall, BFE and audit policy were not touched.");
        var dir = Path.Combine(RepoRoot(), "artifacts", "findings"); Directory.CreateDirectory(dir);
        File.WriteAllLines(Path.Combine(dir, "w31b-canary.md"), md);
        Console.WriteLine($"\nVerdict: {(all ? "PASS" : "FAIL")}   Report: {Path.Combine(dir, "w31b-canary.md")}");
        return all ? 0 : 1;
    }

    sealed class StopSuite : Exception { }

    // ---------- entry ----------
    static int Main(string[] args)
    {
        string cmd = args.Length > 0 ? args[0] : "state";
        try
        {
            switch (cmd)
            {
                case "r-suite": return Suite();
                case "b-suite": return SuiteB();
                case "s320": return Stage320();
                case "analyze":
                {
                    int i = Array.IndexOf(args, "--old"); var lines = Analyze(i >= 0 && i + 1 < args.Length ? args[i + 1] : null);
                    foreach (var l in lines) Console.WriteLine(l);
                    var dir = Path.Combine(RepoRoot(), "artifacts", "findings"); Directory.CreateDirectory(dir);
                    File.WriteAllLines(Path.Combine(dir, "w31b-filter-delta.md"), new[] { "# Filter count context (measurements only, no attribution)", "" }.Concat(lines.Select(l => "- " + l)));
                    return 0;
                }
                case "hold-canary":
                {
                    using var e = new Eng(true);
                    Check(Fwp.FwpmTransactionBegin0(e.H, 0), "begin"); CreateObjects(e.H); var id = CreateCanaryFilter(e.H, null); Check(Fwp.FwpmTransactionCommit0(e.H), "commit");
                    Console.WriteLine($"READY pid={Environment.ProcessId} filter={id}"); Console.Out.Flush();
                    Thread.Sleep(120000);
                    return 0;
                }
                case "inspect":
                {
                    using var e = new Eng(false); var d = Probe(e.H); bool all = true;
                    Console.WriteLine($"canary_count={d.Ours.Count}");
                    foreach (var id in d.Ours) { var (ok, text) = InspectFilter(e.H, id); all &= ok; Console.WriteLine("canary " + text); }
                    Console.WriteLine($"canary_ok={all && d.Ours.Count > 0}");
                    return 0;
                }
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
