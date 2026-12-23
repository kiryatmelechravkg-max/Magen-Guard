// READ-ONLY diagnostic: tries to open and close a WFP engine handle from a native .NET host. Creates nothing.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

static class Native
{
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    public static extern uint FwpmEngineOpen0(string? server, uint authn, IntPtr ident, IntPtr session, out IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr h);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
}

static class Program
{
    static int Main()
    {
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        var lines = new List<string>
        {
            "# 3.0 engine-open diagnostic from .NET host (read only)", "",
            $"runtime: {RuntimeInformation.FrameworkDescription}; 64-bit: {Environment.Is64BitProcess}; admin: {admin}",
            $"os: {RuntimeInformation.OSDescription}", "",
            "| authn | session | result |", "|---|---|---|"
        };
        IntPtr sess = Marshal.AllocHGlobal(256);
        for (int i = 0; i < 256; i++) Marshal.WriteByte(sess, i, 0);
        bool anyOk = false;
        foreach (uint authn in new uint[] { 10, 0xFFFFFFFF, 9, 0 })
            foreach (var (name, sp) in new[] { ("null", IntPtr.Zero), ("zeroed-struct", sess) })
            {
                uint rc = Native.FwpmEngineOpen0(null, authn, IntPtr.Zero, sp, out var h);
                if (rc == 0) { anyOk = true; Native.FwpmEngineClose0(h); }
                lines.Add($"| {authn} | {name} | 0x{rc:X8} |");
            }
        lines.Add(""); lines.Add($"any call succeeded: {anyOk}");
        var dir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "artifacts", "findings"));
        Directory.CreateDirectory(dir);
        File.WriteAllLines(Path.Combine(dir, "w0-engine-diag-dotnet.md"), lines);
        foreach (var l in lines) Console.WriteLine(l);
        return anyOk ? 0 : 1;
    }
}
