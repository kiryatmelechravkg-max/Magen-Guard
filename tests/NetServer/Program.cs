using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace MagenGuard.NetServer;

// NetServer is the independent observer for network tests. It accepts TCP connections, sends "OK\n",
// and appends one JSON line per accepted connection to --log. If a connection was blocked, no line appears.
//
//   NetServer [--bind 0.0.0.0] [--port 0] --log FILE [--ready-file FILE] [--duration-ms 0]
//
// --port 0 picks a free port. The chosen port is written to --ready-file once the server is listening.
// --duration-ms 0 means run until Ctrl+C or until the process is killed.

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        var o = ParseOptions(args);
        if (!o.TryGetValue("log", out var logPath))
        {
            Console.Error.WriteLine("usage: NetServer --log FILE [--bind IP] [--port N] [--ready-file FILE] [--duration-ms MS]");
            return 2;
        }

        var bind = IPAddress.Parse(o.TryGetValue("bind", out var b) ? b : "0.0.0.0");
        var port = o.TryGetValue("port", out var p) ? int.Parse(p) : 0;
        var durationMs = o.TryGetValue("duration-ms", out var d) ? int.Parse(d) : 0;

        using var cts = durationMs > 0 ? new CancellationTokenSource(durationMs) : new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        var listener = new TcpListener(bind, port);
        listener.Start();
        var actualPort = ((IPEndPoint)listener.LocalEndpoint).Port;

        File.WriteAllText(logPath, "");
        if (o.TryGetValue("ready-file", out var readyFile))
            File.WriteAllText(readyFile, actualPort.ToString());

        var accepted = 0;
        try
        {
            while (!cts.IsCancellationRequested)
            {
                using var client = await listener.AcceptTcpClientAsync(cts.Token);
                accepted++;
                var entry = new
                {
                    ts = DateTime.UtcNow.ToString("o"),
                    @event = "accept",
                    remote = client.Client.RemoteEndPoint?.ToString(),
                    local = client.Client.LocalEndPoint?.ToString(),
                };
                File.AppendAllText(logPath, JsonSerializer.Serialize(entry) + "\n");

                try { await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes("OK\n"), cts.Token); }
                catch { /* client may have gone away */ }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        finally
        {
            listener.Stop();
        }

        File.AppendAllText(logPath, JsonSerializer.Serialize(new { ts = DateTime.UtcNow.ToString("o"), @event = "stopped", count = accepted }) + "\n");
        return 0;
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
