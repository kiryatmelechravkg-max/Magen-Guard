using System.Text;
using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Phase 1b, part 1: what the identity of a file is, and what each kind of identity can and cannot tell apart.
// No container is involved here; UpdateScenarioTests then checks enforcement for each of these file states.
public class IdentityTests
{
    private sealed record SigRow(string Case, SignatureState Expected, ProgramIdentity Id, string Note)
    {
        public bool Ok => Id.Signature.State == Expected;
    }

    [WindowsFact]
    public void Signature_states_are_told_apart_without_touching_the_trust_store()
    {
        using var ws = new TestWorkspace(Path.GetPathRoot(Path.GetTempPath()));
        var dir = ws.CreateDir("bin");
        var pubA = TestPublisher.Create(ws.CreateDir("certs"), "MG Test Publisher A");
        var pubB = TestPublisher.Create(ws.CreateDir("certs-b"), "MG Test Publisher B");

        var probe = Path.Combine(Path.GetDirectoryName(Repo.FindDll("ProbeApp"))!, "ProbeApp.exe");
        Assert.True(File.Exists(probe), $"ProbeApp.exe (apphost) was not built next to ProbeApp.dll: {probe}");

        string Make(string name, string source = null!)
        {
            var target = Path.Combine(dir, name);
            File.Copy(source ?? probe, target, overwrite: true);
            return target;
        }

        var rows = new List<SigRow>();
        var notes = new List<string>();

        var unsigned = Make("unsigned.exe");
        rows.Add(new("unsigned apphost", SignatureState.Unsigned, ProgramIdentity.Compute(unsigned), ""));

        var signedA = Make("signedA.exe");
        notes.Add("sign A: " + pubA.Sign(signedA));
        var idA = ProgramIdentity.Compute(signedA);
        rows.Add(new("signed by test publisher A", SignatureState.SignedUntrustedChain, idA, "self-signed; certificate kept out of every store"));

        var signedB = Make("signedB.exe");
        notes.Add("sign B: " + pubB.Sign(signedB));
        var idB = ProgramIdentity.Compute(signedB);
        rows.Add(new("signed by test publisher B", SignatureState.SignedUntrustedChain, idB, "same program, different signer"));

        var tamperedA = Make("tamperedA.exe", signedA);
        FileBytes.FlipByte(tamperedA);
        rows.Add(new("A-signed, one byte changed afterwards", SignatureState.DigestMismatch, ProgramIdentity.Compute(tamperedA), "signer certificate is still readable from the file"));

        var ms = Make("microsoft.exe", ContainerHelper.DotnetExe());
        rows.Add(new("dotnet.exe as shipped by Microsoft (copy)", SignatureState.Trusted, ProgramIdentity.Compute(ms), "embedded signature, chains to a root trusted on this machine"));

        var msTampered = Make("microsoft-tampered.exe", ms);
        FileBytes.FlipByte(msTampered);
        rows.Add(new("Microsoft-signed, one byte changed", SignatureState.DigestMismatch, ProgramIdentity.Compute(msTampered), ""));

        // Rules built from A's signed file.
        var approved = IdentityRule.ByPublisher(idA, allowUntrustedChain: true);
        var publisherChecks = new (string Case, bool Expected, bool Actual)[]
        {
            ("publisher rule A vs A-signed file", true, approved.Matches(idA)),
            ("publisher rule A vs B-signed file", false, approved.Matches(idB)),
            ("publisher rule A vs A-signed file with one byte changed", false, approved.Matches(ProgramIdentity.Compute(tamperedA))),
            ("publisher rule A vs unsigned file", false, approved.Matches(ProgramIdentity.Compute(unsigned))),
            ("publisher rule A WITHOUT allowing untrusted chains vs A-signed file (what a real deployment does)", false,
                IdentityRule.ByPublisher(idA, allowUntrustedChain: false).Matches(idA)),
        };

        var sb = new StringBuilder();
        sb.AppendLine("# 1b identity: signature states and publisher rule");
        sb.AppendLine();
        sb.AppendLine($"Generated {DateTime.UtcNow:u}. Self-signed test certificates live only in PFX files in the test workspace; no certificate store was modified.");
        sb.AppendLine();
        sb.AppendLine("| file | expected state | observed state | HRESULT | signer | ok | note |");
        sb.AppendLine("|---|---|---|---|---|---|---|");
        foreach (var r in rows)
            sb.AppendLine($"| {r.Case} | {r.Expected} | {r.Id.Signature.State} | 0x{r.Id.Signature.HResult:X8} | {r.Id.Signature.SignerSubject ?? "-"} | {(r.Ok ? "yes" : "NO")} | {r.Note} |");
        sb.AppendLine();
        sb.AppendLine("| publisher rule check | expected match | observed match | ok |");
        sb.AppendLine("|---|---|---|---|");
        foreach (var c in publisherChecks)
            sb.AppendLine($"| {c.Case} | {c.Expected} | {c.Actual} | {(c.Expected == c.Actual ? "yes" : "NO")} |");
        sb.AppendLine();
        sb.AppendLine("Signing output: " + string.Join(" // ", notes));
        var path = FindingsReport.Write("b2-identity-states.md", sb.ToString());

        var bad = rows.Where(r => !r.Ok).Select(r => $"{r.Case}: expected {r.Expected}, got {r.Id.Signature.State} (0x{r.Id.Signature.HResult:X8})")
            .Concat(publisherChecks.Where(c => c.Expected != c.Actual).Select(c => $"{c.Case}: expected {c.Expected}, got {c.Actual}"))
            .ToList();
        Assert.True(bad.Count == 0, $"{bad.Count} identity checks failed (table: {path}):\n  " + string.Join("\n  ", bad) + "\nSigning output: " + string.Join(" // ", notes));
        Assert.Equal(pubA.Thumbprint, idA.Signature.SignerThumbprint, ignoreCase: true);
        Assert.Equal(pubB.Thumbprint, idB.Signature.SignerThumbprint, ignoreCase: true);
    }

    [WindowsFact]
    public void Size_and_time_do_not_prove_a_file_is_unchanged_and_path_identity_resolves_aliases()
    {
        using var ws = new TestWorkspace(Path.GetPathRoot(Path.GetTempPath()));
        var probe = Path.Combine(Path.GetDirectoryName(Repo.FindDll("ProbeApp"))!, "ProbeApp.exe");
        var dir = ws.CreateDir("app");
        var exe = Path.Combine(dir, "ProbeApp.exe");
        File.Copy(probe, exe);

        var before = ProgramIdentity.Compute(exe);
        var originalTime = File.GetLastWriteTimeUtc(exe);

        FileBytes.FlipByte(exe);                       // same size
        File.SetLastWriteTimeUtc(exe, originalTime);   // same timestamp, as an installer that preserves times would leave it
        var after = ProgramIdentity.Compute(exe);

        // Alias: a junction pointing at the same folder.
        var link = ws.At("link");
        var mk = Tool.Run("cmd.exe", "/c", "mklink", "/J", link, dir);
        Assert.True(mk.ExitCode == 0, "mklink /J failed: " + mk.Output);
        var viaLink = ProgramIdentity.Compute(Path.Combine(link, "ProbeApp.exe"));

        var statKeyEqual = before.StatKey == after.StatKey;
        var hashDiffers = before.Sha256 != after.Sha256;
        var aliasResolved = string.Equals(viaLink.FinalPath, after.FinalPath, StringComparison.OrdinalIgnoreCase);

        var sb = new StringBuilder();
        sb.AppendLine("# 1b identity: cache key and path aliases");
        sb.AppendLine();
        sb.AppendLine($"Generated {DateTime.UtcNow:u}.");
        sb.AppendLine();
        sb.AppendLine("| check | result |");
        sb.AppendLine("|---|---|");
        sb.AppendLine($"| same size and same last-write time after a one-byte change | stat key equal: {statKeyEqual} ({before.StatKey}) |");
        sb.AppendLine($"| SHA-256 after the change | differs: {hashDiffers} |");
        sb.AppendLine($"| path through a junction alias resolves to the real file | {aliasResolved} ({viaLink.FinalPath}) |");
        sb.AppendLine();
        sb.AppendLine("Meaning: an identity cache keyed by size and modification time is not safe against a replacement that preserves both. Re-hash on every launch, or key the cache on something the file system updates itself (for example the NTFS change journal), never on those two values alone.");
        var path = FindingsReport.Write("b2-identity-cache.md", sb.ToString());

        Assert.True(statKeyEqual, $"the test could not preserve size and time, so it proves nothing (see {path})");
        Assert.True(hashDiffers, $"the one-byte change did not change the hash (see {path})");
        Assert.True(aliasResolved, $"a junction alias produced a different path identity (see {path})");
    }
}
