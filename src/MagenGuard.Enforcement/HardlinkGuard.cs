using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace MagenGuard.Enforcement;

// Thrown instead of applying a grant that would change ACLs outside the granted folder.
public sealed class AclExposureException : Exception
{
    public IReadOnlyList<string> Findings { get; }

    public AclExposureException(IReadOnlyList<string> findings)
        : base($"{findings.Count} finding(s); applying a propagating ACE would also change the ACL of files that have another name " +
               $"outside the tree, or the tree cannot be fully inspected. First: {findings[0]}")
    {
        Findings = findings;
    }
}

// A2 run 1 showed that a hardlink inside the granted folder to a file in a forbidden folder is the SAME file object:
// ACE propagation rewrote its ACL and the container could then read and overwrite the forbidden file.
// This guard finds such files BEFORE any ACL is changed. Links (junctions, symlinks) are not entered: they are separate
// objects and propagation does not cross them (A2: junction, directory and file symlink rows stayed unchanged).
[SupportedOSPlatform("windows")]
public static class HardlinkGuard
{
    // Every entry is a reason NOT to apply the grant: a file shared with a name outside the tree, or something that could
    // not be inspected (unknown is treated as unsafe).
    public static IReadOnlyList<string> FindExposures(string directory)
    {
        var root = Path.GetFullPath(directory).TrimEnd('\\') + "\\";
        var findings = new List<string>();
        var pending = new Stack<string>();
        pending.Push(directory);

        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            List<FileSystemInfo> entries;
            try
            {
                entries = new DirectoryInfo(dir).EnumerateFileSystemInfos().ToList();
            }
            catch (Exception ex)
            {
                findings.Add($"cannot list '{dir}': {ex.Message}");
                continue;
            }

            foreach (var entry in entries)
            {
                if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                if (entry is DirectoryInfo) pending.Push(entry.FullName);
                else Inspect(entry.FullName, root, findings);
            }
        }
        return findings;
    }

    private static void Inspect(string file, string root, List<string> findings)
    {
        var path = file.StartsWith(@"\\", StringComparison.Ordinal) ? file : @"\\?\" + file;
        using var handle = Native.CreateFileW(path, 0, 7 /* share all */, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0x00200000 /* OPEN_REPARSE_POINT */, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            findings.Add($"cannot inspect '{file}' (error {Marshal.GetLastWin32Error()})");
            return;
        }

        if (!Native.GetFileInformationByHandle(handle, out var info))
        {
            findings.Add($"cannot read link count of '{file}' (error {Marshal.GetLastWin32Error()})");
            return;
        }
        if (info.NumberOfLinks <= 1) return;

        var names = LinkNames(file);
        if (names.Count == 0)
        {
            findings.Add($"'{file}' has {info.NumberOfLinks} names but they could not be listed");
            return;
        }

        var drive = Path.GetPathRoot(file)!.TrimEnd('\\'); // FindFirstFileNameW returns names relative to the volume root
        foreach (var name in names)
        {
            var full = drive + name;
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                findings.Add($"'{file}' is also reachable as '{full}' (outside the granted tree)");
        }
    }

    private static List<string> LinkNames(string file)
    {
        const int ErrorMoreData = 234;
        var names = new List<string>();
        uint length = 512;
        var buffer = new StringBuilder((int)length);

        var find = Native.FindFirstFileNameW(file, 0, ref length, buffer);
        if (find == Native.InvalidHandle && Marshal.GetLastWin32Error() == ErrorMoreData)
        {
            buffer = new StringBuilder((int)length);
            find = Native.FindFirstFileNameW(file, 0, ref length, buffer);
        }
        if (find == Native.InvalidHandle) return names;

        try
        {
            do
            {
                names.Add(buffer.ToString());
                buffer.Clear();
                length = (uint)buffer.Capacity;
            }
            while (Native.FindNextFileNameW(find, ref length, buffer));
        }
        finally
        {
            Native.FindClose(find);
        }
        return names;
    }

    private static class Native
    {
        public static readonly IntPtr InvalidHandle = new(-1);

        [StructLayout(LayoutKind.Sequential)]
        public struct ByHandleFileInformation
        {
            public uint FileAttributes;
            public FILETIME CreationTime;
            public FILETIME LastAccessTime;
            public FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern SafeFileHandle CreateFileW(
            string fileName, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleFileInformation info);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr FindFirstFileNameW(string fileName, uint flags, ref uint stringLength, StringBuilder linkName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FindNextFileNameW(IntPtr find, ref uint stringLength, StringBuilder linkName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FindClose(IntPtr find);
    }
}
