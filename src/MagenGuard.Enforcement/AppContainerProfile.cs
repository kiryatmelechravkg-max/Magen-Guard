using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace MagenGuard.Enforcement;

public sealed record LaunchResult(int ExitCode, string Output, bool TimedOut, int ProcessId);

// An AppContainer profile created for one protected program. The container has NO capabilities
// (no network, no user folders); access is added only by explicit ACEs for Sid.
// Dispose deletes the profile, so a test or an uninstall can return to the original state.
[SupportedOSPlatform("windows")]
public sealed class AppContainerProfile : IDisposable
{
    private bool _deleted;

    public string Name { get; }
    public SecurityIdentifier Sid { get; }

    private AppContainerProfile(string name, SecurityIdentifier sid)
    {
        Name = name;
        Sid = sid;
    }

    // Container names: letters, digits, '.', '-', '_'; at most 64 characters.
    public static AppContainerProfile Create(string name)
    {
        var hr = NativeMethods.CreateAppContainerProfile(name, name, "Magen Guard POC container", IntPtr.Zero, 0, out var sidPtr);
        if (hr == NativeMethods.HResultAlreadyExists)
            hr = NativeMethods.DeriveAppContainerSidFromAppContainerName(name, out sidPtr);
        if (hr != 0)
            Marshal.ThrowExceptionForHR(hr);

        try
        {
            return new AppContainerProfile(name, new SecurityIdentifier(sidPtr));
        }
        finally
        {
            NativeMethods.FreeSid(sidPtr);
        }
    }

    // Starts exePath inside this container and waits for it. stdout and stderr are captured together.
    public LaunchResult Run(
        string exePath,
        IReadOnlyList<string> args,
        IReadOnlyDictionary<string, string>? environment = null,
        int timeoutMs = 30000,
        string? workingDirectory = null)
    {
        var commandLine = new StringBuilder(Quote(exePath));
        foreach (var a in args) commandLine.Append(' ').Append(Quote(a));

        var outRead = IntPtr.Zero; var outWrite = IntPtr.Zero;
        var inRead = IntPtr.Zero; var inWrite = IntPtr.Zero;
        IntPtr attributeList = IntPtr.Zero, capsPtr = IntPtr.Zero, sidPtr = IntPtr.Zero, handlesPtr = IntPtr.Zero, envPtr = IntPtr.Zero;
        var attributeListInitialized = false;
        var pi = new NativeMethods.ProcessInformation();

        try
        {
            var sa = new NativeMethods.SecurityAttributes { Length = Marshal.SizeOf<NativeMethods.SecurityAttributes>(), InheritHandle = 1 };

            // Child stdout/stderr: parent keeps the read end (not inheritable).
            Check(NativeMethods.CreatePipe(out outRead, out outWrite, ref sa, 0), "CreatePipe(stdout)");
            Check(NativeMethods.SetHandleInformation(outRead, NativeMethods.HandleFlagInherit, 0), "SetHandleInformation(stdout)");

            // Child stdin: parent closes the write end at once, so the child sees end-of-file.
            Check(NativeMethods.CreatePipe(out inRead, out inWrite, ref sa, 0), "CreatePipe(stdin)");
            NativeMethods.CloseHandle(inWrite);
            inWrite = IntPtr.Zero;

            // Native copy of the container SID.
            var sidBytes = new byte[Sid.BinaryLength];
            Sid.GetBinaryForm(sidBytes, 0);
            sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
            Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);

            var caps = new NativeMethods.SecurityCapabilities { AppContainerSid = sidPtr };
            capsPtr = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMethods.SecurityCapabilities>());
            Marshal.StructureToPtr(caps, capsPtr, false);

            // Only the two pipe ends are inherited, so no other handle of this process leaks into the container.
            handlesPtr = Marshal.AllocHGlobal(IntPtr.Size * 2);
            Marshal.WriteIntPtr(handlesPtr, 0, inRead);
            Marshal.WriteIntPtr(handlesPtr, IntPtr.Size, outWrite);

            var listSize = IntPtr.Zero;
            NativeMethods.InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref listSize); // expected to fail and report the size
            attributeList = Marshal.AllocHGlobal(listSize);
            Check(NativeMethods.InitializeProcThreadAttributeList(attributeList, 2, 0, ref listSize), "InitializeProcThreadAttributeList");
            attributeListInitialized = true;

            Check(NativeMethods.UpdateProcThreadAttribute(attributeList, 0, NativeMethods.ProcThreadAttributeSecurityCapabilities,
                capsPtr, (IntPtr)Marshal.SizeOf<NativeMethods.SecurityCapabilities>(), IntPtr.Zero, IntPtr.Zero),
                "UpdateProcThreadAttribute(SECURITY_CAPABILITIES)");
            Check(NativeMethods.UpdateProcThreadAttribute(attributeList, 0, NativeMethods.ProcThreadAttributeHandleList,
                handlesPtr, (IntPtr)(IntPtr.Size * 2), IntPtr.Zero, IntPtr.Zero),
                "UpdateProcThreadAttribute(HANDLE_LIST)");

            var si = new NativeMethods.StartupInfoEx { AttributeList = attributeList };
            si.StartupInfo.Cb = Marshal.SizeOf<NativeMethods.StartupInfoEx>();
            si.StartupInfo.Flags = NativeMethods.StartfUseStdHandles;
            si.StartupInfo.StdInput = inRead;
            si.StartupInfo.StdOutput = outWrite;
            si.StartupInfo.StdError = outWrite;

            envPtr = Marshal.StringToHGlobalUni(BuildEnvironmentBlock(environment));
            var cwd = workingDirectory ?? Path.GetDirectoryName(exePath);

            Check(NativeMethods.CreateProcessW(
                exePath, commandLine, IntPtr.Zero, IntPtr.Zero, true,
                NativeMethods.ExtendedStartupInfoPresent | NativeMethods.CreateUnicodeEnvironment | NativeMethods.CreateNoWindow,
                envPtr, cwd, ref si, out pi), "CreateProcess (AppContainer)");

            // The child owns its copies now; closing ours lets the reader see end-of-file when the child exits.
            NativeMethods.CloseHandle(outWrite); outWrite = IntPtr.Zero;
            NativeMethods.CloseHandle(inRead); inRead = IntPtr.Zero;

            var reader = new StreamReader(new FileStream(new SafeFileHandle(outRead, ownsHandle: true), FileAccess.Read, 4096, false), Encoding.UTF8);
            outRead = IntPtr.Zero; // now owned by the stream
            var readTask = Task.Run(reader.ReadToEnd);

            var timedOut = NativeMethods.WaitForSingleObject(pi.Process, (uint)timeoutMs) == NativeMethods.WaitTimeout;
            if (timedOut) NativeMethods.TerminateProcess(pi.Process, 0xDEAD);

            NativeMethods.GetExitCodeProcess(pi.Process, out var exitCode);

            // A grandchild holding the pipe could block the read forever; give it a short grace period.
            var output = readTask.Wait(3000) ? readTask.Result : "<output reader timed out>";
            if (readTask.IsCompleted) reader.Dispose();

            return new LaunchResult(unchecked((int)exitCode), output, timedOut, pi.ProcessId);
        }
        finally
        {
            if (attributeListInitialized) NativeMethods.DeleteProcThreadAttributeList(attributeList);
            if (attributeList != IntPtr.Zero) Marshal.FreeHGlobal(attributeList);
            if (capsPtr != IntPtr.Zero) Marshal.FreeHGlobal(capsPtr);
            if (sidPtr != IntPtr.Zero) Marshal.FreeHGlobal(sidPtr);
            if (handlesPtr != IntPtr.Zero) Marshal.FreeHGlobal(handlesPtr);
            if (envPtr != IntPtr.Zero) Marshal.FreeHGlobal(envPtr);
            foreach (var h in new[] { outRead, outWrite, inRead, inWrite, pi.Thread, pi.Process })
                if (h != IntPtr.Zero) NativeMethods.CloseHandle(h);
        }
    }

    public void Dispose()
    {
        if (_deleted) return;
        _deleted = true;
        NativeMethods.DeleteAppContainerProfile(Name); // best effort: nothing useful to do on failure here
    }

    private static void Check(bool ok, string what)
    {
        if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), $"{what} failed");
    }

    // Microsoft argv quoting rules (CommandLineToArgvW compatible).
    internal static string Quote(string arg)
    {
        if (arg.Length > 0 && arg.IndexOfAny([' ', '\t', '\n', '\v', '"']) < 0) return arg;

        var sb = new StringBuilder("\"");
        var backslashes = 0;
        foreach (var c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1).Append('"');
                backslashes = 0;
            }
            else
            {
                sb.Append('\\', backslashes).Append(c);
                backslashes = 0;
            }
        }
        sb.Append('\\', backslashes * 2).Append('"');
        return sb.ToString();
    }

    // The parent's environment plus overrides, as a sorted double-NUL-terminated UTF-16 block.
    private static string BuildEnvironmentBlock(IReadOnlyDictionary<string, string>? overrides)
    {
        var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables())
            vars[(string)e.Key] = (string?)e.Value ?? "";
        if (overrides is not null)
            foreach (var kv in overrides) vars[kv.Key] = kv.Value;

        var sb = new StringBuilder();
        foreach (var kv in vars.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
            sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        sb.Append('\0');
        return sb.ToString();
    }
}
