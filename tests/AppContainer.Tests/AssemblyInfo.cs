using System.Runtime.Versioning;

// These tests exercise Windows-only APIs; the individual facts skip themselves elsewhere.
[assembly: SupportedOSPlatform("windows")]

// Test classes must not overlap: the subprocess test starts detached children and runs a CIM/process sweep, and in run 3
// one A1 matrix cell lost its output ("output reader timed out") while that test was running in parallel.
[assembly: Xunit.CollectionBehavior(DisableTestParallelization = true)]
