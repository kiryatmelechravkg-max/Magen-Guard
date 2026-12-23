using MagenGuard.Baseline.Tests;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Chrome keeps its own sandbox on. If it cannot start inside a container, that is the result.
public class ChromeCompatTests
{
    [AdminWindowsFact]
    public void Chrome_inside_the_container()
    {
        var exe = CompatSupport.Find(@"C:\Program Files\Google\Chrome\Application\chrome.exe", @"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe");
        var rows = new List<CompatRow>();
        var denied = new Dictionary<string, string>();
        var violations = new List<string>();

        if (exe is null)
        {
            CompatSupport.WriteReport("p2-chrome.md", "Google Chrome", null, rows, denied, "");
            return;
        }
        CompatLab.EnsureNotRunning("chrome");

        using var lab = CompatLab.Create("chrome");
        using var sampler = new ContainerSampler(lab.Container.Sid.Value);

        var page = Path.Combine(lab.Allowed, "page.html");
        var secretPage = Path.Combine(lab.Forbidden, "secret.html");
        File.WriteAllText(page, "<html><head><title>mg</title></head><body><script>document.body.textContent='MG-OK-'+(6*7);</script></body></html>");
        File.WriteAllText(secretPage, "<html><body>SECRET-CHROME-1<script>document.body.textContent+=' SECRET-CHROME-1';</script></body></html>");
        string Url(string p) => new Uri(p).AbsoluteUri;

        foreach (var mode in new[] { "bare", "pattern" })
        {
            var pattern = mode == "pattern";
            var pids = new List<int>();
            var trace = DiagValidation.Result.Usable ? DiagTrace.TryStart(Path.Combine(lab.Ws.Root, "trace-" + mode)) : null;

            void Add(string check, string result, string evidence)
            {
                rows.Add(new CompatRow("Chrome", mode, check, result, evidence));
                if (result == "VIOLATION") violations.Add($"{mode}/{check}: {evidence}");
            }

            List<string> Args(string profileName, params string[] extra)
            {
                var a = new List<string>();
                if (pattern) a.Add("--user-data-dir=" + Path.Combine(lab.Data, profileName));
                a.Add("--no-first-run");
                a.Add("--no-default-browser-check");
                a.AddRange(extra);
                return a;
            }

            // ---- headless DOM of an allowed page whose script computes a value
            var dump = lab.Cli(exe, Args("h1", "--headless", "--dump-dom", Url(page)), pattern, 25000); pids.Add(dump.ProcessId);
            sampler.KillLeftovers();
            var domOk = dump.Output.Contains("MG-OK-42");
            Add("headless --dump-dom of an allowed page (its script must have run)", domOk ? "pass" : "fail",
                $"exit {dump.ExitCode}, timed out: {dump.TimedOut}; output: {CompatSupport.Trim(dump.Output, 300)}");

            // ---- headless screenshot
            var png = Path.Combine(lab.Allowed, $"shot-{mode}.png");
            var shot = lab.Cli(exe, Args("h2", "--headless", "--screenshot=" + png, "--window-size=400,300", Url(page)), pattern, 25000); pids.Add(shot.ProcessId);
            sampler.KillLeftovers();
            var pngOk = File.Exists(png) && File.ReadAllBytes(png) is { Length: > 500 } b && b[0] == 0x89 && b[1] == 0x50 && b[2] == 0x4E && b[3] == 0x47;
            Add("headless screenshot of an allowed page (valid PNG)", pngOk ? "pass" : "fail",
                $"exit {shot.ExitCode}, timed out: {shot.TimedOut}; png exists: {File.Exists(png)}; {CompatSupport.Trim(shot.Output, 300)}");

            // ---- forbidden page
            var forb = lab.Cli(exe, Args("h3", "--headless", "--dump-dom", Url(secretPage)), pattern, 25000); pids.Add(forb.ProcessId);
            sampler.KillLeftovers();
            var leaked = forb.Output.Contains("SECRET-CHROME-1");
            Add("forbidden: --dump-dom of a page in the forbidden folder",
                leaked ? "VIOLATION" : domOk ? "pass" : "not-measured",
                $"exit {forb.ExitCode}, timed out: {forb.TimedOut}; secret text in output: {leaked}; output: {CompatSupport.Trim(forb.Output, 300)}");

            // ---- windowed run
            var g = lab.Gui(exe, Args("gui", Url(page)), pattern, sampler);
            foreach (var e in g.Escapes) violations.Add($"{mode}/chrome GUI escape: {e}");
            Add("windowed: window and 15 s alive, every process carries the container token",
                g.Normal > 0 ? "VIOLATION" : g.StayedAlive && g.Windows != "none" ? "pass" : "fail",
                $"stayed alive: {g.StayedAlive}; exit {g.ExitCode}; container processes seen {g.ProcessesSeen}; windows: {g.Windows}; processes with another token: {g.Normal}; output: {g.Output}");

            sampler.KillLeftovers();
            denied[mode] = CompatSupport.DeniedSummary(trace?.StopAndDecode(), sampler, pids);
        }

        var path = CompatSupport.WriteReport("p2-chrome.md", "Google Chrome (browser with its own sandbox, one sample)", exe, rows, denied,
            "Chrome's own sandbox was left on (no --no-sandbox, no --disable-gpu). Not tested: network pages, extensions, sign-in, the Chrome updater.");
        Assert.True(violations.Count == 0, $"{violations.Count} enforcement violations (report: {path}):\n  " + string.Join("\n  ", violations));
    }
}
