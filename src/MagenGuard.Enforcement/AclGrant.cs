using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace MagenGuard.Enforcement;

// Named rights bundles, so tests say what they mean. Each is an ALLOW grant; nothing here ever denies.
[SupportedOSPlatform("windows")]
public static class Rights
{
    // Read file data, attributes and the ACL; list directories; open handles (Synchronize).
    public const FileSystemRights Read =
        FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;

    // Create files, write and append data and attributes. FileAccess.Write on an existing file needs
    // exactly this set (GENERIC_WRITE), so a narrower grant would fail for the wrong reason.
    public const FileSystemRights Write =
        FileSystemRights.CreateFiles | FileSystemRights.AppendData | FileSystemRights.WriteAttributes |
        FileSystemRights.WriteExtendedAttributes | FileSystemRights.ReadPermissions | FileSystemRights.Synchronize;

    // Delete files (DELETE on the file) and delete children of a directory (FILE_DELETE_CHILD).
    // Renaming additionally needs Write (FILE_ADD_FILE in the destination directory).
    public const FileSystemRights Delete =
        FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.Synchronize;
}

// One explicit allow-ACE for one SID on one directory, inherited by its contents.
// Dispose removes exactly that ACE (removal propagates to the inherited copies).
[SupportedOSPlatform("windows")]
public sealed class AclGrant : IDisposable
{
    private readonly DirectoryInfo _directory;
    private readonly FileSystemAccessRule _rule;
    private bool _removed;

    private AclGrant(DirectoryInfo directory, FileSystemAccessRule rule)
    {
        _directory = directory;
        _rule = rule;
    }

    public static AclGrant Apply(string directory, SecurityIdentifier sid, FileSystemRights rights)
    {
        var dir = new DirectoryInfo(directory);
        var rule = new FileSystemAccessRule(
            sid, rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow);

        var security = dir.GetAccessControl();
        security.AddAccessRule(rule);
        dir.SetAccessControl(security);
        return new AclGrant(dir, rule);
    }

    public void Dispose()
    {
        if (_removed) return;
        _removed = true;

        var security = _directory.GetAccessControl();
        security.RemoveAccessRuleSpecific(_rule);
        _directory.SetAccessControl(security);
    }
}
