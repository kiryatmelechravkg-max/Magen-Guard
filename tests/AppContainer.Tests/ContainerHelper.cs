using System.Runtime.InteropServices;
using System.Text.Json;
using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;

namespace MagenGuard.AppContainer.Tests;

internal static class ContainerHelper
{
    public static string NewName() => "mg.test." + Guid.NewGuid().ToString("N")[..12];

    public static string DotnetExe()
    {
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(dir.Trim(), "dotnet.exe");
            if (File.Exists(candidate)) return candidate;
        }
        var fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        return File.Exists(fallback) ? fallback : throw new FileNotFoundException("dotnet.exe not found on PATH or in Program Files");
    }

    // Copies the built ProbeApp into the workspace so the container is granted access to the copy,
    // never to the repo (which may live in a protected folder).
    public static string CopyProbe(TestWorkspace ws)
    {
        var source = Path.GetDirectoryName(Repo.FindDll("ProbeApp"))!;
        var target = ws.CreateDir(@"tools\ProbeApp");
        foreach (var file in Directory.GetFiles(source))
            File.Copy(file, Path.Combine(target, Path.GetFileName(file)), overwrite: true);
        return Path.Combine(target, "ProbeApp.dll");
    }

    // Token view of a running process from outside: "container", "normal" or "unknown: <why>". Used to attribute leftover processes.
    public static string ProcessToken(int pid)
    {
        var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (h == IntPtr.Zero) return "unknown: OpenProcess error " + Marshal.GetLastWin32Error();
        try
        {
            if (!OpenProcessToken(h, 0x8 /* TOKEN_QUERY */, out var token))
                return "unknown: OpenProcessToken error " + Marshal.GetLastWin32Error();
            try
            {
                if (!GetTokenInformation(token, 29 /* TokenIsAppContainer */, out int isContainer, sizeof(int), out _))
                    return "unknown: GetTokenInformation error " + Marshal.GetLastWin32Error();
                return isContainer != 0 ? "container" : "normal";
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(h); }
    }

    // The AppContainer SID of a running process, or null when it is not an AppContainer process or cannot be opened.
    // Lets a sampler find every process of one container, including children started by the program itself.
    public static string? AppContainerSidOf(int pid)
    {
        var h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            if (!OpenProcessToken(h, 0x8, out var token)) return null;
            try
            {
                GetTokenInformationPtr(token, 31 /* TokenAppContainerSid */, IntPtr.Zero, 0, out var needed);
                if (needed <= 0) return null;
                var buffer = Marshal.AllocHGlobal(needed);
                try
                {
                    if (!GetTokenInformationPtr(token, 31, buffer, needed, out _)) return null;
                    var psid = Marshal.ReadIntPtr(buffer);
                    return psid == IntPtr.Zero ? null : new System.Security.Principal.SecurityIdentifier(psid).Value;
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseHandle(token); }
        }
        finally { CloseHandle(h); }
    }

    [DllImport("advapi32.dll", SetLastError = true, EntryPoint = "GetTokenInformation")]
    private static extern bool GetTokenInformationPtr(IntPtr token, int infoClass, IntPtr info, int length, out int returned);

    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetTokenInformation(IntPtr token, int infoClass, out int info, int length, out int returned);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);

    // Runs ProbeApp inside the container (dotnet.exe + ProbeApp.dll), with MG_TEST_ROOTS set.
    public static LaunchResult RunProbe(AppContainerProfile profile, string probeDll, string testRoots, params string[] probeArgs)
    {
        var args = new List<string> { probeDll };
        args.AddRange(probeArgs);
        return profile.Run(DotnetExe(), args, new Dictionary<string, string> { ["MG_TEST_ROOTS"] = testRoots });
    }

    // ProbeApp prints one JSON line; this returns it, or fails with the full captured output.
    public static ProbeOutcome Parse(LaunchResult r)
    {
        var last = r.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .LastOrDefault(l => l.StartsWith('{'));
        if (last is null)
            throw new Xunit.Sdk.XunitException(
                $"ProbeApp produced no JSON inside the container (exit code {r.ExitCode}, timed out: {r.TimedOut}). Output:\n{r.Output}");

        using var doc = JsonDocument.Parse(last);
        return new ProbeOutcome(r.ExitCode, doc.RootElement.Clone());
    }
}
