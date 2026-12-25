// 3.2.0 - preparation stage for the Block-filter proof. NO FILTER OF ANY KIND IS CREATED HERE (no Block, no Permit).
// It measures: (1) the control matrix on IPv4 and IPv6 loopback with no filter installed, (2) how the test EXE would be
// identified (app id) and that two copies are the same bytes, (3) a read-only scan of existing ALE filters,
// (4) whether `netsh wfp capture` leaves any ETW session or engine option behind, and (5) that everything we started is gone.
// Writes artifacts\findings\w320-prep.md. Run from an elevated PowerShell through tools\wfp-320.ps1.
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml;

static partial class Program
{
    static readonly List<Process> TrackedProcs = new();
    sealed record Chk(string Name, bool Pass, string Detail);
    sealed class Srv { public Child C = null!; public string Log = ""; public int Port; public string Name = ""; public string Bind = ""; }

    // ---------- process helpers (every process we start is tracked and killed in the cleanup) ----------
    static (int exit, string text, bool timedOut) RunExe(string exe, string[] args, int timeoutMs, string? cwd = null, Dictionary<string, string>? env = null)
    {
        var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        if (cwd != null) psi.WorkingDirectory = cwd;
        foreach (var a in args) psi.ArgumentList.Add(a);
        if (env != null) foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;
        var sb = new StringBuilder(); var p = new Process { StartInfo = psi };
        p.OutputDataReceived += (_, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
        lock (TrackedProcs) TrackedProcs.Add(p);
        p.Start(); p.BeginOutputReadLine(); p.BeginErrorReadLine();
        if (!p.WaitForExit(timeoutMs)) { try { p.Kill(true); } catch { } lock (sb) return (-1, sb.ToString(), true); }
        p.WaitForExit();
        lock (sb) return (p.ExitCode, sb.ToString(), false);
    }

    static Child StartExe(string exe, string[] args, string? cwd, Dictionary<string, string>? env)
    {
        var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        if (cwd != null) psi.WorkingDirectory = cwd;
        foreach (var a in args) psi.ArgumentList.Add(a);
        if (env != null) foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;
        var c = new Child { P = new Process { StartInfo = psi } };
        DataReceivedEventHandler h = (_, e) => { if (e.Data == null) return; lock (c.Out) c.Out.AppendLine(e.Data); };
        c.P.OutputDataReceived += h; c.P.ErrorDataReceived += h;
        lock (TrackedProcs) TrackedProcs.Add(c.P);
        c.P.Start(); c.P.BeginOutputReadLine(); c.P.BeginErrorReadLine();
        return c;
    }

    static JsonElement? LastJson(string text)
    {
        foreach (var line in Enumerable.Reverse(text.Split('\n')))
        {
            var t = line.Trim();
            if (!t.StartsWith("{")) continue;
            try { using var d = JsonDocument.Parse(t); return d.RootElement.Clone(); } catch { }
        }
        return null;
    }

    static string? J(JsonElement? e, params string[] path)
    {
        if (e == null) return null; var cur = e.Value;
        foreach (var k in path) { if (cur.ValueKind != JsonValueKind.Object || !cur.TryGetProperty(k, out var n)) return null; cur = n; }
        return cur.ValueKind == JsonValueKind.String ? cur.GetString() : cur.ToString();
    }

    static string NtPathOf(string dosPath)
    {
        var drive = dosPath[..2]; var sb = new StringBuilder(1024);
        if (Fwp.QueryDosDevice(drive, sb, 1024) == 0) throw new InvalidOperationException("QueryDosDevice failed");
        return (sb.ToString().Split('\0')[0] + dosPath[2..]).ToLowerInvariant();
    }

    static string? FindBinDir(string root, string name)
    {
        var bin = Path.Combine(root, "tests", name, "bin");
        if (!Directory.Exists(bin)) return null;
        var exe = Directory.GetFiles(bin, name + ".exe", SearchOption.AllDirectories).OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
        return exe == null ? null : Path.GetDirectoryName(exe);
    }

    static void CopyDir(string src, string dst)
    {
        Directory.CreateDirectory(dst);
        foreach (var f in Directory.GetFiles(src)) File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true);
        foreach (var d in Directory.GetDirectories(src)) CopyDir(d, Path.Combine(dst, Path.GetFileName(d)));
    }

    static string Sha(string file) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file)))[..16];

    // ---------- servers ----------
    static Srv StartServer(string netServerExe, string ws, string bind, string name)
    {
        var ready = Path.Combine(ws, name + ".ready"); var log = Path.Combine(ws, name + ".log");
        var s = new Srv { Name = name, Log = log, Bind = bind };
        s.C = StartExe(netServerExe, new[] { "--bind", bind, "--port", "0", "--log", log, "--ready-file", ready, "--duration-ms", "600000" }, ws, null);
        for (int i = 0; i < 100 && !File.Exists(ready); i++) Thread.Sleep(100);
        for (int i = 0; i < 20 && s.Port == 0; i++) { try { s.Port = int.Parse(File.ReadAllText(ready).Trim()); } catch { Thread.Sleep(100); } }
        if (s.Port == 0) throw new InvalidOperationException($"server {name} did not report a port: " + s.C.Text);
        return s;
    }

    static List<(string remote, string local)> Accepts(Srv s)
    {
        var l = new List<(string, string)>();
        try
        {
            using var fs = new FileStream(s.Log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); using var sr = new StreamReader(fs);
            string? line;
            while ((line = sr.ReadLine()) != null)
            {
                if (!line.Contains("\"accept\"")) continue;
                try { using var d = JsonDocument.Parse(line); l.Add((d.RootElement.GetProperty("remote").GetString() ?? "", d.RootElement.GetProperty("local").GetString() ?? "")); } catch { }
            }
        }
        catch { }
        return l;
    }

    // ---------- matrix cells (all must SUCCEED while no filter exists) ----------
    static (bool ok, string detail) OutByExe(string ws, string label, string exe, Srv s, IPAddress ip)
    {
        int before = Accepts(s).Count;
        var (exit, text, to) = RunExe(exe, new[] { "net", "connect", "--host", ip.ToString(), "--port", s.Port.ToString(), "--timeout-ms", "5000" }, 20000, Path.GetDirectoryName(exe), new() { ["MG_TEST_ROOTS"] = ws });
        var j = LastJson(text); Thread.Sleep(300);
        var acc = Accepts(s); int delta = acc.Count - before;
        string? ok = J(j, "success"), local = J(j, "extra", "local"), banner = J(j, "extra", "banner"), err = J(j, "errorName");
        bool tie = delta == 1 && acc.Count > 0 && acc[^1].remote == local;
        bool pass = !to && ok == "True" && banner == "OK" && tie;
        return (pass, $"{label}: probe success={ok} error={err} banner={banner} local={local}; server accepts +{delta}, server saw remote={(acc.Count > 0 ? acc[^1].remote : "-")} -> {(pass ? "PASS" : "FAIL")}");
    }

    static (bool ok, string detail) OutInProc(string label, Srv s, IPAddress ip)
    {
        int before = Accepts(s).Count; string local = "-", banner = "-", err = "";
        try
        {
            using var c = new TcpClient(ip.AddressFamily); using var cts = new CancellationTokenSource(5000);
            c.ConnectAsync(ip, s.Port, cts.Token).AsTask().GetAwaiter().GetResult();
            local = c.Client.LocalEndPoint?.ToString() ?? "-";
            var buf = new byte[16]; c.ReceiveTimeout = 2000; int n = c.GetStream().Read(buf, 0, buf.Length); banner = Encoding.ASCII.GetString(buf, 0, n).Trim();
        }
        catch (Exception e) { err = e.GetType().Name + ": " + e.Message; }
        Thread.Sleep(300); var acc = Accepts(s); int delta = acc.Count - before;
        bool pass = err == "" && banner == "OK" && delta == 1 && acc[^1].remote == local;
        return (pass, $"{label}: in-process client ({Path.GetFileName(Environment.ProcessPath)}) banner={banner} local={local} {err}; server accepts +{delta} -> {(pass ? "PASS" : "FAIL")}");
    }

    static (bool ok, string detail) InByExe(string ws, string label, string exe, IPAddress ip, int n)
    {
        var ready = Path.Combine(ws, $"listen-{n}.ready");
        var c = StartExe(exe, new[] { "net", "listen", "--bind", ip.ToString(), "--port", "0", "--timeout-ms", "10000", "--ready-file", ready }, Path.GetDirectoryName(exe), new() { ["MG_TEST_ROOTS"] = ws });
        int port = 0; for (int i = 0; i < 80 && port == 0; i++) { if (File.Exists(ready)) { try { port = int.Parse(File.ReadAllText(ready).Trim()); } catch { } } if (port == 0) Thread.Sleep(100); }
        if (port == 0) { try { c.P.Kill(true); } catch { } return (false, $"{label}: listener never reported a port: {c.Text.Trim()} -> FAIL"); }
        string local = "-", err = "";
        try { using var cl = new TcpClient(ip.AddressFamily); using var cts = new CancellationTokenSource(5000); cl.ConnectAsync(ip, port, cts.Token).AsTask().GetAwaiter().GetResult(); local = cl.Client.LocalEndPoint?.ToString() ?? "-"; Thread.Sleep(300); }
        catch (Exception e) { err = e.GetType().Name + ": " + e.Message; }
        bool exited = c.P.WaitForExit(12000); if (!exited) { try { c.P.Kill(true); } catch { } } else c.P.WaitForExit();
        var j = LastJson(c.Text); string? ok = J(j, "success"), remote = J(j, "extra", "remote");
        bool pass = err == "" && exited && ok == "True" && remote == local;
        return (pass, $"{label}: listener {Path.GetFileName(Path.GetDirectoryName(exe))}\\{Path.GetFileName(exe)} on {ip}:{port}; client local={local} {err}; listener success={ok} saw remote={remote} -> {(pass ? "PASS" : "FAIL")}");
    }

    static (bool ok, string detail) InInProc(string label, IPAddress ip)
    {
        string local = "-", remote = "-", err = "";
        try
        {
            var l = new TcpListener(ip, 0); l.Start(); int port = ((IPEndPoint)l.LocalEndpoint).Port;
            try
            {
                var acceptTask = l.AcceptTcpClientAsync();
                using var cl = new TcpClient(ip.AddressFamily); using var cts = new CancellationTokenSource(5000);
                cl.ConnectAsync(ip, port, cts.Token).AsTask().GetAwaiter().GetResult(); local = cl.Client.LocalEndPoint?.ToString() ?? "-";
                if (!acceptTask.Wait(5000)) throw new TimeoutException("accept timed out");
                using var srv = acceptTask.Result; remote = srv.Client.RemoteEndPoint?.ToString() ?? "-";
            }
            finally { l.Stop(); }
        }
        catch (Exception e) { err = e.GetType().Name + ": " + e.Message; }
        bool pass = err == "" && local == remote;
        return (pass, $"{label}: in-process listener+client ({Path.GetFileName(Environment.ProcessPath)}) client local={local} server saw={remote} {err} -> {(pass ? "PASS" : "FAIL")}");
    }

    // ---------- engine options (read only) ----------
    static string[] ReadEngineOptions()
    {
        using var e = new Eng(false); var res = new List<string>();
        for (uint o = 0; o <= 6; o++)
        {
            uint rc = Fwp.FwpmEngineGetOption0(e.H, o, out var p);
            if (rc != 0) { res.Add($"option{o}=error 0x{rc:X8}"); continue; }
            try
            {
                var v = Marshal.PtrToStructure<FwpValue0>(p); ulong val = v.value;
                val = v.type switch { 1 => val & 0xFF, 2 => val & 0xFFFF, 3 => val & 0xFFFFFFFF, _ => val };
                res.Add($"option{o}=type{v.type}:{val}");
            }
            finally { Fwp.FwpmFreeMemory0(ref p); }
        }
        return res.ToArray();
    }

    static string[] EtwSessions()
    {
        var (x, text, to) = RunExe("logman.exe", new[] { "query", "-ets" }, 30000);
        if (to || x != 0) return new[] { $"<logman failed exit={x} timeout={to}>" };
        var lines = text.Replace("\r", "").Split('\n'); int dash = Array.FindIndex(lines, l => l.StartsWith("---"));
        return lines.Skip(dash + 1).Select(l => System.Text.RegularExpressions.Regex.Split(l.Trim(), @"\s{2,}")[0]).Where(n => n.Length > 0).OrderBy(n => n, StringComparer.Ordinal).ToArray();
    }

    // ---------- the stage ----------
    static int Stage320()
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Run from an elevated PowerShell."); return 2; }
        Console.WriteLine("3.2.0 preparation. NO FILTER (no Block, no Permit) is created in this stage.");
        Console.WriteLine(@"EMERGENCY: powershell -File .\tools\wfp-rollback.ps1 -Execute -StopCapture ; then powershell -File .\tools\cleanup-poc.ps1");
        var checks = new List<Chk>(); var doc = new List<string>();
        void Add(string n, bool p, string d) { checks.Add(new Chk(n, p, d)); Console.WriteLine($"{(p ? "PASS" : "FAIL")}  {n}: {d}"); }

        Baseline = ChildState(out var bn); Thread.Sleep(5000); var b2 = ChildState(out _);
        if (Baseline == null || b2 == null || Baseline.Provider != "absent" || Baseline.Sublayer != "absent" || Baseline.Ours.Count != 0 || b2.KeyHash != Baseline.KeyHash || b2.Total != Baseline.Total)
        { Console.WriteLine("Baseline is not clean/stable or not measurable - stopping, nothing was created. " + bn); return 1; }
        Console.WriteLine($"Baseline (stable over 5 s): {Describe(Baseline)}");
        doc.Add($"Baseline (stable over 5 s): {Describe(Baseline)}");

        var root = RepoRoot(); var drive = Path.GetPathRoot(Environment.SystemDirectory)!;
        var ws = Path.Combine(drive, "mg-test-wfp-" + Guid.NewGuid().ToString("N")[..8]);
        var servers = new List<Srv>(); bool captureStarted = false, captureStopConfirmed = false;
        string[] etsBefore = Array.Empty<string>(); string[] optBefore = Array.Empty<string>();
        var captureDoc = new List<string>(); var matrixDoc = new List<string>(); var scanDoc = new List<string>(); var idDoc = new List<string>();

        try
        {
            // 0. Prior capture state (do not start if one may already be running)
            var st0 = RunExe("netsh.exe", new[] { "wfp", "capture", "status" }, 30000);
            captureDoc.Add($"`netsh wfp capture status` before: exit={st0.exit}: " + st0.text.Replace("\r", "").Replace("\n", " | "));
            etsBefore = EtwSessions(); optBefore = ReadEngineOptions();
            captureDoc.Add("ETW sessions before: " + string.Join(" ; ", etsBefore));
            captureDoc.Add("engine options before: " + string.Join(" ", optBefore));
            bool opt0 = optBefore.Any(o => o.StartsWith("option0=type"));
            Add("engine option 'collect net events' readable (before)", opt0, optBefore.FirstOrDefault(o => o.StartsWith("option0")) ?? "missing");
            // Fail-safe: the only accepted "no capture" state is exit 0, no timeout, and the whole output equal to the observed message.
            var st0Norm = string.Join(" ", st0.text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            bool noCapture = st0.exit == 0 && !st0.timedOut && string.Equals(st0Norm, "No capture is in progress.", StringComparison.OrdinalIgnoreCase);
            if (!noCapture)
                throw new InvalidOperationException($"capture state is not clearly 'no capture' (exit={st0.exit}, timedOut={st0.timedOut}) - stopping, not starting a capture. Status text: '{st0Norm}'");

            // 1. Binaries and workspace
            var probeDir = FindBinDir(root, "ProbeApp"); var netDir = FindBinDir(root, "NetServer");
            Add("ProbeApp.exe and NetServer.exe found in build output", probeDir != null && netDir != null, $"ProbeApp={probeDir} NetServer={netDir}");
            if (probeDir == null || netDir == null) throw new InvalidOperationException("build ProbeApp and NetServer first");
            Directory.CreateDirectory(ws); CopyDir(probeDir, Path.Combine(ws, "blocked")); CopyDir(probeDir, Path.Combine(ws, "control"));
            var blockedExe = Path.Combine(ws, "blocked", "ProbeApp.exe"); var controlExe = Path.Combine(ws, "control", "ProbeApp.exe"); var serverExe = Path.Combine(netDir, "NetServer.exe");
            doc.Add($"Workspace: {ws} (removed at the end)");

            // 2. Identity of the future test EXE
            string hb = Sha(blockedExe), hc = Sha(controlExe);
            Add("two ProbeApp copies are the same bytes", hb == hc, $"sha256[..16] blocked={hb} control={hc}");
            foreach (var (label, exe) in new[] { ("blocked", blockedExe), ("control", controlExe) })
            {
                var (x, text, to) = RunExe(exe, new[] { "whoami" }, 20000, Path.GetDirectoryName(exe), new() { ["MG_TEST_ROOTS"] = ws });
                var img = J(LastJson(text), "extra", "imagePath");
                Add($"{label} copy runs as its own image", !to && string.Equals(img, exe, StringComparison.OrdinalIgnoreCase), $"process image path={img}");
            }
            var nt = NtPathOf(blockedExe); string apiForm = "-"; uint arc = Fwp.FwpmGetAppIdFromFileName0(blockedExe, out var blob);
            if (arc == 0 && blob != IntPtr.Zero) { var bb = Marshal.PtrToStructure<ByteBlob0>(blob); apiForm = (Marshal.PtrToStringUni(bb.data) ?? "?").ToLowerInvariant(); Fwp.FwpmFreeMemory0(ref blob); }
            Add("app id of the test EXE: API form equals manual NT-path form", arc == 0 && apiForm.TrimEnd('\0') == nt, $"FwpmGetAppIdFromFileName0 rc=0x{arc:X8} api='{apiForm}' manual='{nt}'");
            idDoc.Add($"blocked EXE app id (NT path): {nt}");

            // 3. Read-only scan of existing ALE filters
            var dumpFile = Path.Combine(root, "artifacts", "wfp", "s320-filters.xml"); Directory.CreateDirectory(Path.GetDirectoryName(dumpFile)!); DumpTo(dumpFile);
            var xdoc = new XmlDocument(); xdoc.Load(dumpFile);
            var layers = new[] { "ale_auth_connect_v4", "ale_auth_connect_v6", "ale_auth_recv_accept_v4", "ale_auth_recv_accept_v6" };
            int inLayers = 0; var byAction = new Dictionary<string, int>(); var risky = new List<string>();
            foreach (XmlNode it in xdoc.SelectNodes("//*[local-name()='filterKey']/parent::*")!)
            {
                string T(string n) => it.SelectSingleNode("*[local-name()='" + n + "']")?.InnerText.Trim() ?? "";
                var layer = T("layerKey").ToLowerInvariant(); if (!layers.Any(l => layer.Contains(l))) continue;
                inLayers++; var act = it.SelectSingleNode("*[local-name()='action']/*[local-name()='type']")?.InnerText.Trim() ?? "?";
                var k = layers.First(l => layer.Contains(l)) + " / " + act; byAction[k] = byAction.GetValueOrDefault(k) + 1;
                bool notPermit = !act.Contains("PERMIT", StringComparison.OrdinalIgnoreCase);
                if (notPermit)
                {
                    var fields = string.Join(",", it.SelectNodes(".//*[local-name()='filterCondition']//*[local-name()='fieldKey']")!.Cast<XmlNode>().Select(n => n.InnerText.Trim()).Distinct());
                    var nm = it.SelectSingleNode("*[local-name()='displayData']/*[local-name()='name']")?.InnerText.Trim() ?? "";
                    risky.Add($"{layer} | action={act} | provider={(T("providerKey") == "" ? "(none)" : T("providerKey"))} | name='{nm}' | condition fields: {(fields == "" ? "(none)" : fields)}");
                }
            }
            scanDoc.Add($"ALE filters at the four layers: {inLayers}. Counts by layer/action: " + string.Join("; ", byAction.OrderBy(k => k.Key).Select(k => $"{k.Key}={k.Value}")));
            scanDoc.Add($"Filters at those layers whose action is NOT a plain permit: {risky.Count}. Listed (max 60), NOT interpreted automatically - whether any can match loopback is for review:");
            foreach (var r in risky.Take(60)) scanDoc.Add("  " + r);
            Add("read-only scan of existing ALE filters completed", inLayers > 0, $"{inLayers} filters at the four layers, {risky.Count} non-permit (listed in the report)");

            // 4. Servers and the control matrix (no filter exists)
            bool v6 = true; try { var l6 = new TcpListener(IPAddress.IPv6Loopback, 0); l6.Start(); l6.Stop(); } catch (Exception e) { v6 = false; matrixDoc.Add("IPv6 loopback unavailable: " + e.Message); }
            Add("IPv6 loopback usable", v6, v6 ? "listener on ::1 works" : "NOT-MEASURED for IPv6 (counts as failure)");
            var s4a = StartServer(serverExe, ws, "127.0.0.1", "s4a"); var s4b = StartServer(serverExe, ws, "127.0.0.1", "s4b"); servers.Add(s4a); servers.Add(s4b);
            Srv? s6a = null, s6b = null; if (v6) { s6a = StartServer(serverExe, ws, "::1", "s6a"); s6b = StartServer(serverExe, ws, "::1", "s6b"); servers.Add(s6a); servers.Add(s6b); }
            var portLine = $"PORTS (chosen at run time): IPv4 server A={s4a.Port}, B={s4b.Port}" + (v6 ? $"; IPv6 server A={s6a!.Port}, B={s6b!.Port}" : "; IPv6 not available");
            Console.WriteLine(portLine); doc.Add(portLine);

            int lc = 0;
            foreach (var (fam, ip, a, b) in new[] { ("IPv4", IPAddress.Loopback, s4a, s4b), ("IPv6", IPAddress.IPv6Loopback, s6a, s6b) })
            {
                if (a == null || b == null) { Add($"matrix {fam}", false, "NOT-MEASURED (no server)"); continue; }
                var rows = new List<(string, (bool ok, string detail))>
                {
                    ($"{fam} outbound: blocked-copy -> server A", OutByExe(ws, $"{fam} out blocked->A", blockedExe, a, ip)),
                    ($"{fam} outbound: control-path copy -> server A", OutByExe(ws, $"{fam} out control->A", controlExe, a, ip)),
                    ($"{fam} outbound: other process -> server A", OutInProc($"{fam} out other-process->A", a, ip)),
                    ($"{fam} outbound: blocked-copy -> server B (other port)", OutByExe(ws, $"{fam} out blocked->B", blockedExe, b, ip)),
                    ($"{fam} inbound: blocked-copy listens", InByExe(ws, $"{fam} in blocked listens", blockedExe, ip, ++lc)),
                    ($"{fam} inbound: control-path copy listens", InByExe(ws, $"{fam} in control listens", controlExe, ip, ++lc)),
                    ($"{fam} inbound: other process listens", InInProc($"{fam} in other-process listens", ip)),
                    ($"{fam} inbound: blocked-copy listens (second port)", InByExe(ws, $"{fam} in blocked listens #2", blockedExe, ip, ++lc)),
                };
                foreach (var (name, r) in rows) { matrixDoc.Add(r.detail); Add(name, r.ok, r.ok ? "connected, server/listener confirmed the same endpoints" : r.detail); }
            }

            // 5. netsh wfp capture mechanics (temporary trace; stopped and verified)
            var cab = Path.Combine(ws, "s320.cab");
            var start = RunExe("netsh.exe", new[] { "wfp", "capture", "start", "file=" + cab }, 60000, ws);
            captureDoc.Add($"capture start (file=...): exit={start.exit} timedOut={start.timedOut}: " + start.text.Replace("\r", "").Replace("\n", " | "));
            if (start.exit != 0) { start = RunExe("netsh.exe", new[] { "wfp", "capture", "start" }, 60000, ws); captureDoc.Add($"capture start (no file arg): exit={start.exit}: " + start.text.Replace("\r", "").Replace("\n", " | ")); }
            captureStarted = start.exit == 0; Add("capture started", captureStarted, $"exit={start.exit}");
            if (captureStarted)
            {
                var etsDuring = EtwSessions(); var optDuring = ReadEngineOptions();
                captureDoc.Add("ETW sessions during capture: new = " + string.Join(" ; ", etsDuring.Except(etsBefore)));
                captureDoc.Add("engine options during capture: " + string.Join(" ", optDuring));
                var act = OutInProc("activity during capture (v4 out, other process)", s4a, IPAddress.Loopback); captureDoc.Add(act.detail); Thread.Sleep(1000);
                var stop = RunExe("netsh.exe", new[] { "wfp", "capture", "stop" }, 240000, ws);
                captureDoc.Add($"capture stop: exit={stop.exit} timedOut={stop.timedOut}: " + stop.text.Replace("\r", "").Replace("\n", " | "));
                captureStopConfirmed = stop.exit == 0 && !stop.timedOut; Add("capture stopped", captureStopConfirmed, $"exit={stop.exit}");
                var cabs = Directory.GetFiles(ws, "*.cab").Concat(Directory.GetFiles(ws, "*.etl")).ToArray();
                var cabFile = cabs.FirstOrDefault(f => f.EndsWith(".cab", StringComparison.OrdinalIgnoreCase));
                Add("capture output file exists and is not empty", cabFile != null && new FileInfo(cabFile).Length > 0, cabFile == null ? "no .cab found in workspace" : $"{cabFile} {new FileInfo(cabFile).Length} bytes");
                if (cabFile != null)
                {
                    var ex = Path.Combine(ws, "cap"); Directory.CreateDirectory(ex);
                    var exr = RunExe("expand.exe", new[] { "-F:*", cabFile, ex }, 120000); captureDoc.Add($"expand: exit={exr.exit}");
                    var keep = Path.Combine(root, "artifacts", "wfp"); Directory.CreateDirectory(keep); File.Copy(cabFile, Path.Combine(keep, "s320-capture.cab"), true);
                    foreach (var f in Directory.GetFiles(ex)) captureDoc.Add($"extracted: {Path.GetFileName(f)} {new FileInfo(f).Length} bytes");
                    var xml = Directory.GetFiles(ex, "*.xml").FirstOrDefault();
                    if (xml != null)
                    {
                        var tally = new Dictionary<string, int>(); int drops = 0;
                        using (var xr = XmlReader.Create(xml, new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore }))
                            while (xr.Read()) { if (xr.NodeType == XmlNodeType.Element) tally[xr.LocalName] = tally.GetValueOrDefault(xr.LocalName) + 1; else if (xr.NodeType == XmlNodeType.Text && xr.Value.Contains("CLASSIFY_DROP", StringComparison.OrdinalIgnoreCase)) drops++; }
                        captureDoc.Add($"{Path.GetFileName(xml)} element tally (top 15): " + string.Join(", ", tally.OrderByDescending(k => k.Value).Take(15).Select(k => $"{k.Key}={k.Value}")));
                        captureDoc.Add($"mentions of CLASSIFY_DROP in the capture: {drops} (no filter existed, so this stage cannot show drop attribution: NOT MEASURED here)");
                        Add("capture output parsed", tally.Count > 0, $"{tally.Count} distinct element names");
                    }
                    else Add("capture output parsed", false, "no XML found after expand (NOT-MEASURED)");
                }
                var etsAfter = EtwSessions(); var optAfter = ReadEngineOptions();
                captureDoc.Add("ETW sessions after stop: " + string.Join(" ; ", etsAfter)); captureDoc.Add("engine options after stop: " + string.Join(" ", optAfter));
                Add("no ETW session left after capture stop", etsAfter.SequenceEqual(etsBefore), etsAfter.SequenceEqual(etsBefore) ? "identical to before" : "DIFFERENT. before=[" + string.Join(";", etsBefore) + "] after=[" + string.Join(";", etsAfter) + "]");
                Add("no engine option left changed after capture stop", optAfter.SequenceEqual(optBefore), optAfter.SequenceEqual(optBefore) ? "all options identical to before" : "DIFFERENT. before=[" + string.Join(" ", optBefore) + "] after=[" + string.Join(" ", optAfter) + "]");
                var st1 = RunExe("netsh.exe", new[] { "wfp", "capture", "status" }, 30000); captureDoc.Add($"`netsh wfp capture status` after: exit={st1.exit}: " + st1.text.Replace("\r", "").Replace("\n", " | "));
            }
        }
        catch (Exception ex) { Add("EXCEPTION", false, ex.Message); }
        finally
        {
            // Cleanup always runs: stop the capture we started, kill everything we started, remove the workspace.
            if (captureStarted && !captureStopConfirmed) { var s = RunExe("netsh.exe", new[] { "wfp", "capture", "stop" }, 240000, ws); captureDoc.Add($"cleanup capture stop: exit={s.exit}"); }
            lock (TrackedProcs) foreach (var p in TrackedProcs) { try { if (!p.HasExited) p.Kill(true); } catch { } }
            foreach (var p in TrackedProcs) { try { p.WaitForExit(5000); } catch { } }
            for (int i = 0; i < 10 && Directory.Exists(ws); i++) { try { Directory.Delete(ws, true); } catch { Thread.Sleep(500); } }
        }

        // ---- proof that nothing is left ----
        var left = new List<string>();
        foreach (var name in new[] { "ProbeApp", "NetServer" }) foreach (var p in Process.GetProcessesByName(name)) left.Add($"{name} pid {p.Id}");
        lock (TrackedProcs) foreach (var p in TrackedProcs) { try { if (!p.HasExited) left.Add($"tracked pid {p.Id} still running"); } catch { } }
        Add("no ProbeApp/NetServer processes and no tracked process left", left.Count == 0, left.Count == 0 ? $"0 left of {TrackedProcs.Count} processes started" : string.Join("; ", left));
        Add("workspace folder removed", !Directory.Exists(ws), ws);
        var etsEnd = EtwSessions(); Add("ETW sessions equal to the start of the stage", etsEnd.SequenceEqual(etsBefore), etsEnd.SequenceEqual(etsBefore) ? "identical" : "DIFFERENT: " + string.Join(";", etsEnd));
        var optEnd = ReadEngineOptions(); Add("engine options equal to the start of the stage", optEnd.SequenceEqual(optBefore), optEnd.SequenceEqual(optBefore) ? "identical" : "DIFFERENT: " + string.Join(" ", optEnd));
        var fl = new List<string>(); bool clean = WaitClean(fl, "FINAL independent WFP view", 10, true); foreach (var l in fl) Console.WriteLine("   " + l);
        Add("WFP final state clean (our objects absent, ours=0, count and hash = baseline)", clean, fl.FirstOrDefault() ?? "");

        bool all = checks.Count > 0 && checks.All(c => c.Pass);
        var md = new List<string> { "# 3.2.0 - preparation (NO filter of any kind created)", "", $"Verdict: **{(all ? "PASS" : "FAIL")}**", "" };
        md.AddRange(doc); md.Add(""); md.Add("| check | result | detail |"); md.Add("|---|---|---|");
        foreach (var c in checks) md.Add($"| {c.Name} | {(c.Pass ? "PASS" : "FAIL")} | {c.Detail.Replace("|", "/")} |");
        md.Add(""); md.Add("## Control matrix (no filter installed; every cell must connect)"); md.AddRange(matrixDoc.Select(l => "- " + l));
        md.Add(""); md.Add("## App identity"); md.AddRange(idDoc.Select(l => "- " + l));
        md.Add(""); md.Add("## Existing ALE filters (read only)"); md.AddRange(scanDoc.Select(l => "- " + l.TrimStart()));
        md.Add(""); md.Add("## netsh wfp capture mechanics"); md.AddRange(captureDoc.Select(l => "- " + l));
        md.Add(""); md.Add("## Final proof"); md.AddRange(fl.Select(l => "- " + l));
        md.Add(""); md.Add("## NOT measured in this stage"); md.Add("- Drop events with filter ids (needs a Block filter, so 3.2.1). Whether capture records them on this machine is unknown.");
        md.Add("- Behaviour with a filter installed. No Block or Permit filter was created in 3.2.0.");
        var dir = Path.Combine(root, "artifacts", "findings"); Directory.CreateDirectory(dir); File.WriteAllLines(Path.Combine(dir, "w320-prep.md"), md);
        Console.WriteLine($"\nVerdict: {(all ? "PASS" : "FAIL")}   Report: {Path.Combine(dir, "w320-prep.md")}");
        return all ? 0 : 1;
    }
}
