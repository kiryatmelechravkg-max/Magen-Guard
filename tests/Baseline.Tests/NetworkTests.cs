using System.Net;
using System.Net.Sockets;
using Xunit;

namespace MagenGuard.Baseline.Tests;

// Three-way verification for network tests: ProbeApp's own result, the independent NetServer log,
// and (in later phases) the WFP event log. Here, with no filters installed, all views must agree.
public class NetworkTests
{
    [Fact]
    public void Connecting_to_a_listening_server_succeeds_and_the_server_sees_the_same_client_endpoint()
    {
        using var ws = new TestWorkspace();
        using var server = NetServerHandle.Start(ws);

        var r = ProbeRunner.Run(ws.Root, "net", "connect", "--host", "127.0.0.1", "--port", server.Port.ToString());

        Assert.True(r.Success);
        Assert.Equal("OK", r.ExtraString("banner"));

        var accepts = server.WaitForAccepts(1);
        var accept = Assert.Single(accepts);
        // The endpoint ProbeApp used locally is the endpoint the server saw as remote.
        Assert.Equal(r.ExtraString("local"), accept.Remote);
    }

    [Fact]
    public void Connecting_to_a_closed_port_is_reported_as_refused_and_the_server_sees_nothing()
    {
        using var ws = new TestWorkspace();
        using var server = NetServerHandle.Start(ws);

        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        var r = ProbeRunner.Run(ws.Root, "net", "connect", "--host", "127.0.0.1", "--port", closedPort.ToString(), "--timeout-ms", "5000");

        Assert.False(r.Success);
        Assert.Equal("ConnectionRefused", r.ErrorName);
        if (OperatingSystem.IsWindows()) Assert.Equal(10061, r.Win32Error); // WSAECONNREFUSED

        Thread.Sleep(300);
        Assert.Empty(server.ReadAccepts());
    }

    [Fact]
    public void Listening_accepts_an_inbound_connection()
    {
        using var ws = new TestWorkspace();
        var ready = ws.At("listen.ready");

        using var listener = ProbeRunner.Start(ws.Root,
            "net", "listen", "--port", "0", "--ready-file", ready, "--timeout-ms", "15000");
        var port = NetServerHandle.WaitForPort(ready, 15000);

        using (var client = new TcpClient())
        {
            client.Connect(IPAddress.Loopback, port);
        }

        var r = listener.Wait();
        Assert.True(r.Success);
        Assert.Equal(port, r.ExtraInt("port"));
    }
}
