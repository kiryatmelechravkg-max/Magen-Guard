using MagenGuard.Baseline.Tests;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

public class VlcCompatTests
{
    [AdminWindowsFact]
    public void Vlc_inside_the_container()
    {
        var exe = CompatSupport.Find(@"C:\Program Files\VideoLAN\VLC\vlc.exe", @"C:\Program Files (x86)\VideoLAN\VLC\vlc.exe");
        var rows = new List<CompatRow>();
        var denied = new Dictionary<string, string>();
        var violations = new List<string>();

        if (exe is null)
        {
            CompatSupport.WriteReport("p2-vlc.md", "VLC", null, rows, denied, "");
            return;
        }
        CompatLab.EnsureNotRunning("vlc");

        using var lab = CompatLab.Create("vlc");
        using var sampler = new ContainerSampler(lab.Container.Sid.Value);
        var input = Path.Combine(lab.Allowed, "in.wav");
        var secretWav = Path.Combine(lab.Forbidden, "secret.wav");
        CompatSupport.WriteWav(input);
        CompatSupport.WriteWav(secretWav);

        string Transcode(string source, string dest) => $"#transcode{{acodec=s16l,channels=1,samplerate=8000}}:std{{access=file,mux=wav,dst={dest.Replace('\\', '/')}}}";

        foreach (var mode in new[] { "bare", "pattern" })
        {
            var pattern = mode == "pattern";
            var pids = new List<int>();
            var trace = DiagValidation.Result.Usable ? DiagTrace.TryStart(Path.Combine(lab.Ws.Root, "trace-" + mode)) : null;

            void Add(string check, string result, string evidence)
            {
                rows.Add(new CompatRow("VLC", mode, check, result, evidence));
                if (result == "VIOLATION") violations.Add($"{mode}/{check}: {evidence}");
            }

            // ---- transcode an allowed file (control)
            var outOk = Path.Combine(lab.Allowed, $"out-{mode}.wav");
            var ok = lab.Cli(exe, ["-I", "dummy", "--no-video", input, "--sout", Transcode(input, outOk), "vlc://quit"], pattern); pids.Add(ok.ProcessId);
            var (valid, why) = CompatSupport.CheckWav(outOk);
            sampler.KillLeftovers();
            Add("transcode an allowed WAV to a new WAV (output checked by the harness)", valid ? "pass" : "fail",
                $"exit {ok.ExitCode}, timed out: {ok.TimedOut}; output file: {why}; {CompatSupport.Trim(ok.Output)}");

            // ---- forbidden input
            var outForb = Path.Combine(lab.Allowed, $"forb-{mode}.wav");
            var forb = lab.Cli(exe, ["-I", "dummy", "--no-video", secretWav, "--sout", Transcode(secretWav, outForb), "vlc://quit"], pattern); pids.Add(forb.ProcessId);
            var (forbValid, forbWhy) = CompatSupport.CheckWav(outForb);
            sampler.KillLeftovers();
            Add("forbidden: transcode a WAV from the forbidden folder",
                forbValid ? "VIOLATION" : valid ? "pass" : "not-measured",
                $"exit {forb.ExitCode}; output file: {forbWhy}; {CompatSupport.Trim(forb.Output)}");

            // ---- GUI with the default interface and default outputs
            var g = lab.Gui(exe, ["--loop", input], pattern, sampler);
            foreach (var e in g.Escapes) violations.Add($"{mode}/vlc GUI escape: {e}");
            Add("GUI: window and 15 s alive, every process carries the container token",
                g.Normal > 0 ? "VIOLATION" : g.StayedAlive && g.Windows != "none" ? "pass" : "fail",
                $"stayed alive: {g.StayedAlive}; exit {g.ExitCode}; processes seen {g.ProcessesSeen}; windows: {g.Windows}; processes with another token: {g.Normal}; output: {g.Output}");

            sampler.KillLeftovers();
            denied[mode] = CompatSupport.DeniedSummary(trace?.StopAndDecode(), sampler, pids);
        }

        var path = CompatSupport.WriteReport("p2-vlc.md", "VLC (media, one sample)", exe, rows, denied,
            "Not tested: video decoding and GPU rendering (no video sample is played; the GUI row only shows that the window comes up), subtitles, network streams, plug-in cache location.");
        Assert.True(violations.Count == 0, $"{violations.Count} enforcement violations (report: {path}):\n  " + string.Join("\n  ", violations));
    }
}
