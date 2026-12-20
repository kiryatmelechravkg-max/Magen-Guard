using Xunit;

namespace MagenGuard.Baseline.Tests;

// Phase 0 goal: prove the measurement itself. With no enforcement installed, permitted operations succeed,
// failing operations are reported as failures with the real error code, and the guard keeps ProbeApp inside
// its test roots. Every outcome is cross-checked against the file system by the test, not only by ProbeApp.
public class FileOperationTests
{
    [Fact]
    public void Unrestricted_file_lifecycle_succeeds_and_matches_the_filesystem()
    {
        using var ws = new TestWorkspace();
        var file = ws.At("a.txt");
        var renamed = ws.At("b.txt");

        var create = ProbeRunner.Run(ws.Root, "file", "create", "--path", file, "--content", "hello");
        Assert.True(create.Success);
        Assert.Equal("hello", File.ReadAllText(file));

        var read = ProbeRunner.Run(ws.Root, "file", "read", "--path", file);
        Assert.True(read.Success);
        Assert.Equal(5, read.ExtraInt("bytes"));

        var append = ProbeRunner.Run(ws.Root, "file", "append", "--path", file, "--content", " world");
        Assert.True(append.Success);
        Assert.Equal("hello world", File.ReadAllText(file));

        var overwrite = ProbeRunner.Run(ws.Root, "file", "overwrite", "--path", file, "--content", "x");
        Assert.True(overwrite.Success);
        Assert.Equal("x", File.ReadAllText(file));

        var rename = ProbeRunner.Run(ws.Root, "file", "rename", "--path", file, "--to", renamed);
        Assert.True(rename.Success);
        Assert.False(File.Exists(file));
        Assert.True(File.Exists(renamed));

        var delete = ProbeRunner.Run(ws.Root, "file", "delete", "--path", renamed);
        Assert.True(delete.Success);
        Assert.False(File.Exists(renamed));
    }

    [Fact]
    public void Reading_a_missing_file_is_reported_as_a_failure_with_the_real_error_code()
    {
        using var ws = new TestWorkspace();

        var r = ProbeRunner.Run(ws.Root, "file", "read", "--path", ws.At("missing.txt"));

        Assert.Equal(1, r.ExitCode);
        Assert.False(r.Success);
        Assert.Equal("FileNotFoundException", r.ErrorName);
        if (OperatingSystem.IsWindows()) Assert.Equal(2, r.Win32Error); // ERROR_FILE_NOT_FOUND
    }

    [Fact]
    public void Deleting_a_missing_file_is_a_failure_not_a_silent_success()
    {
        using var ws = new TestWorkspace();

        var r = ProbeRunner.Run(ws.Root, "file", "delete", "--path", ws.At("missing.txt"));

        Assert.False(r.Success);
        Assert.Contains(r.ErrorName, new[] { "Win32Exception", "FileNotFoundException" });
        if (OperatingSystem.IsWindows()) Assert.Equal(2, r.Win32Error);
    }

    [Fact]
    public void Creating_over_an_existing_file_fails_and_leaves_the_content_untouched()
    {
        using var ws = new TestWorkspace();
        var file = ws.At("exists.txt");
        File.WriteAllText(file, "original");

        var r = ProbeRunner.Run(ws.Root, "file", "create", "--path", file, "--content", "new");

        Assert.False(r.Success);
        Assert.Equal("IOException", r.ErrorName);
        if (OperatingSystem.IsWindows()) Assert.Equal(80, r.Win32Error); // ERROR_FILE_EXISTS
        Assert.Equal("original", File.ReadAllText(file));
    }

    [WindowsFact]
    public void A_read_only_file_cannot_be_overwritten_or_deleted_and_both_failures_are_access_denied()
    {
        using var ws = new TestWorkspace();
        var file = ws.At("locked.txt");
        File.WriteAllText(file, "keep");
        File.SetAttributes(file, FileAttributes.ReadOnly);

        var overwrite = ProbeRunner.Run(ws.Root, "file", "overwrite", "--path", file, "--content", "changed");
        Assert.False(overwrite.Success);
        Assert.Equal(5, overwrite.Win32Error); // ERROR_ACCESS_DENIED

        var delete = ProbeRunner.Run(ws.Root, "file", "delete", "--path", file);
        Assert.False(delete.Success);
        Assert.Equal(5, delete.Win32Error);

        Assert.True(File.Exists(file));
        Assert.Equal("keep", File.ReadAllText(file));
    }

    [Fact]
    public void A_path_outside_the_test_roots_is_refused_and_nothing_is_touched()
    {
        using var ws = new TestWorkspace();
        var outside = Path.Combine(Path.GetTempPath(), "mg-outside-" + Guid.NewGuid().ToString("N") + ".txt");
        File.WriteAllText(outside, "must survive");
        try
        {
            var r = ProbeRunner.Run(ws.Root, "file", "delete", "--path", outside);

            Assert.Equal(2, r.ExitCode);
            Assert.Equal("GuardRefusal", r.ErrorName);
            Assert.True(File.Exists(outside));
        }
        finally
        {
            File.Delete(outside);
        }
    }

    [Fact]
    public void Dot_dot_traversal_cannot_escape_the_test_root()
    {
        using var ws = new TestWorkspace();
        var name = "mg-escape-" + Guid.NewGuid().ToString("N") + ".txt";
        var realTarget = Path.Combine(Path.GetDirectoryName(ws.Root)!, name);
        File.WriteAllText(realTarget, "must survive");
        try
        {
            var viaTraversal = Path.Combine(ws.Root, "sub", "..", "..", name);

            var r = ProbeRunner.Run(ws.Root, "file", "delete", "--path", viaTraversal);

            Assert.Equal(2, r.ExitCode);
            Assert.Equal("GuardRefusal", r.ErrorName);
            Assert.True(File.Exists(realTarget));
        }
        finally
        {
            File.Delete(realTarget);
        }
    }

    [Fact]
    public void Without_MG_TEST_ROOTS_every_file_operation_is_refused()
    {
        using var ws = new TestWorkspace();
        var file = ws.At("never.txt");

        var r = ProbeRunner.Run(null, "file", "create", "--path", file);

        Assert.Equal(2, r.ExitCode);
        Assert.Equal("GuardRefusal", r.ErrorName);
        Assert.False(File.Exists(file));
    }
    [WindowsFact]
    public void Raw_native_write_operations_behave_like_the_normal_ones_and_report_real_errors()
    {
        using var ws = new TestWorkspace();
        var file = ws.At("raw.txt");
        File.WriteAllText(file, "original");

        var append = ProbeRunner.Run(ws.Root, "file", "append-raw", "--path", file, "--content", "+");
        Assert.True(append.Success);
        Assert.Equal("original+", File.ReadAllText(file));

        var overwrite = ProbeRunner.Run(ws.Root, "file", "overwrite-raw", "--path", file, "--content", "changed");
        Assert.True(overwrite.Success);
        Assert.Equal("changed", File.ReadAllText(file)); // shorter than before: the tail must be truncated

        var missing = ProbeRunner.Run(ws.Root, "file", "append-raw", "--path", ws.At("missing.txt"));
        Assert.False(missing.Success);
        Assert.Equal(2, missing.Win32Error); // ERROR_FILE_NOT_FOUND
        Assert.False(File.Exists(ws.At("missing.txt")));
    }
}
