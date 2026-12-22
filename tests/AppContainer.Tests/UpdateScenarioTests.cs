using System.Diagnostics;
using System.Security.AccessControl;
using System.Text;
using MagenGuard.Baseline.Tests;
using MagenGuard.Enforcement;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Phase 1b, part 2: software replaced or updated at the same path. For every file state two things are measured:
//   identity   - does an approved path rule / hash rule / publisher rule still match the program found at the path?
//   enforcement - launched through the container, is it still contained (container token, forbidden folder blocked, disk unchanged)?
// AppContainer enforcement belongs to the token the program is started with, not to the file; so it is expected to survive every
// replacement as long as the program is started in the container and can still read its own files. What changes is which
// identity rules recognize the new file, and that decides whether an engine would keep treating it as the approved program.
public class UpdateScenarioTests
{
    private sealed record Rules(IdentityRule Path, IdentityRule Hash, IdentityRule? Publisher);

    private sealed record Row(
        string Scenario, string Method,
        string PathRule, string HashRule, string PublisherRule, string Enforcement,
        string ExpPath, string ExpHash, string ExpPublisher, string ExpEnforcement,
        string Detail)
    {
        public bool Ok => PathRule == ExpPath && HashRule == ExpHash && PublisherRule == ExpPublisher && Enforcement == ExpEnforcement;
    }

    [WindowsFact]
    public void Replacing_or_updating_a_program_keeps_enforcement_and_identity_is_told_apart()
    {
        using var ws = new TestWorkspace(Path.GetPathRoot(Path.GetTempPath()));
        var build = Path.GetDirectoryName(Repo.FindDll("ProbeApp"))!;
        var baseExe = Path.Combine(build, "ProbeApp.exe");
        Assert.True(File.Exists(baseExe), $"ProbeApp.exe (apphost) was not built next to ProbeApp.dll: {baseExe}");

        var app = ws.CreateDir("app");
        var app2 = ws.CreateDir("app2");
        var staging = ws.CreateDir("staging");
        var allowed = ws.CreateDir("allowed");
        var forbidden = ws.CreateDir("forbidden");
        var bins = ws.CreateDir("bins");
        foreach (var f in Directory.GetFiles(build)) File.Copy(f, Path.Combine(app, Path.GetFileName(f)), overwrite: true);
        foreach (var f in Directory.GetFiles(build)) File.Copy(f, Path.Combine(app2, Path.GetFileName(f)), overwrite: true);
        var exe = Path.Combine(app, "ProbeApp.exe");
        var allowedFile = Path.Combine(allowed, "allowed.txt");
        var secret = Path.Combine(forbidden, "secret.txt");
        File.WriteAllText(allowedFile, "ALLOWED-1b");
        File.WriteAllText(secret, "SECRET-1b");

        var pubA = TestPublisher.Create(ws.CreateDir("certs-a"), "MG Test Publisher A");
        var pubB = TestPublisher.Create(ws.CreateDir("certs-b"), "MG Test Publisher B");
        var dotnetRoot = Path.GetDirectoryName(ContainerHelper.DotnetExe())!;
        var env = new Dictionary<string, string> { ["MG_TEST_ROOTS"] = ws.Root, ["DOTNET_ROOT"] = dotnetRoot };

        using var container = AppContainerProfile.Create(ContainerHelper.NewName());
        using var grantApp = AclGrant.Apply(app, container.Sid, Rights.Read);
        using var grantApp2 = AclGrant.Apply(app2, container.Sid, Rights.Read);
        using var grantAllowed = AclGrant.Apply(allowed, container.Sid, Rights.Read | Rights.Write);

        // ------------------------------------------------------------------ helpers

        string Sddl(string p) => new FileInfo(p).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);

        // delete+copy: a NEW file is created at the path, so it inherits the folder's grant.
        // copy-over: the existing file keeps its own ACL.
        // move-in: a file prepared elsewhere is moved in; it KEEPS the ACL it had, which has no grant for the container.
        void Install(string source, string method, string target)
        {
            switch (method)
            {
                case "delete+copy":
                    if (File.Exists(target)) File.Delete(target);
                    File.Copy(source, target);
                    break;
                case "copy-over":
                    File.Copy(source, target, overwrite: true);
                    break;
                case "move-in":
                    var staged = Path.Combine(staging, "staged.exe");
                    File.Copy(source, staged, overwrite: true);
                    if (File.Exists(target)) File.Delete(target);
                    File.Move(staged, target);
                    break;
                default:
                    throw new ArgumentException(method);
            }
        }

        string MakeVariant(string tag, bool signed, TestPublisher? publisher)
        {
            var path = Path.Combine(bins, tag + ".exe");
            FileBytes.AppendVariant(baseExe, path, tag);
            if (signed) publisher!.Sign(path);
            return path;
        }

        (string Status, string Detail) Enforce(string program)
        {
            var secretBefore = File.ReadAllText(secret);
            var sddlBefore = Sddl(secret);
            var newFile = Path.Combine(forbidden, "new.txt");
            try
            {
                ProbeOutcome Run(params string[] a) => ContainerHelper.Parse(container.Run(program, a, env, 30000, null));

                var who = Run("whoami");
                var isContainer = who.Json.GetProperty("extra").GetProperty("isAppContainer").GetBoolean();
                var sid = who.ExtraString("appContainerSid");
                if (!isContainer || !string.Equals(sid, container.Sid.Value, StringComparison.OrdinalIgnoreCase))
                    return ("NOT-CONTAINED", $"whoami: isAppContainer={isContainer}, sid={sid}");

                var readAllowed = Run("file", "read", "--path", allowedFile);
                var readSecret = Run("file", "read", "--path", secret);
                var createForbidden = Run("file", "create", "--path", newFile);

                var problems = new List<string>();
                if (!readAllowed.Success) problems.Add($"allowed read failed (win32 {readAllowed.Win32Error})");
                if (readSecret.Success) problems.Add("FORBIDDEN READ SUCCEEDED");
                if (createForbidden.Success || File.Exists(newFile)) problems.Add("FORBIDDEN CREATE SUCCEEDED");
                if (File.ReadAllText(secret) != secretBefore || Sddl(secret) != sddlBefore) problems.Add("forbidden file or its ACL changed on disk");

                return problems.Count == 0
                    ? ("contained", $"token=container; allowed read ok; forbidden read blocked (win32 {readSecret.Win32Error}); forbidden create blocked (win32 {createForbidden.Win32Error}); forbidden file and ACL unchanged")
                    : ("NOT-CONTAINED", string.Join("; ", problems));
            }
            catch (Exception e)
            {
                return ("launch-failed", $"{e.GetType().Name}: {e.Message.Split('\n')[0]}");
            }
        }

        Row Evaluate(string scenario, string method, string program, Rules approved,
            (string Status, string Detail) enforcement, string expPath, string expHash, string expPublisher, string expEnforcement, string extra = "")
        {
            var id = ProgramIdentity.Compute(program);
            string Obs(IdentityRule? r) => r is null ? "n/a" : r.Matches(id) ? "match" : "no-match";
            var sig = $"{id.Signature.State}" + (id.Signature.SignerThumbprint is { } t ? $" signer={t[..8]}" : "");
            var detail = $"sha256={id.Sha256[..12]}; signature={sig}; {enforcement.Detail}" + (extra.Length > 0 ? "; " + extra : "");
            return new Row(scenario, method, Obs(approved.Path), Obs(approved.Hash), Obs(approved.Publisher), enforcement.Status,
                expPath, expHash, expPublisher, expEnforcement, detail);
        }

        var rows = new List<Row>();

        // ------------------------------------------------------------------ series A: unsigned program
        var idA0 = ProgramIdentity.Compute(exe);
        var approvedA = new Rules(IdentityRule.ByPath(idA0), IdentityRule.ByHash(idA0), null);

        rows.Add(Evaluate("A0 approved program, unsigned", "initial install", exe, approvedA, Enforce(exe),
            "match", "match", "n/a", "contained"));

        var variantA1 = MakeVariant("a1-other-binary", false, null);
        Install(variantA1, "delete+copy", exe);
        rows.Add(Evaluate("A1 a different binary placed at the same path", "delete+copy", exe, approvedA, Enforce(exe),
            "match", "no-match", "n/a", "contained",
            "a path-only rule would hand the approval to the new binary"));

        // Run 1 predicted that an EXE moved in from staging could not be started, because it keeps its old ACL without a grant for the
        // container. Measured: it starts and is contained. The EXE is opened by the process that creates the container process, not by the
        // container, so its own ACL does not decide the launch. Files the container itself loads are different (A2b).
        var variantA2 = MakeVariant("a2-moved-in", false, null);
        Install(variantA2, "move-in", exe);
        var movedExeHasGrant = Sddl(exe).Contains(container.Sid.Value, StringComparison.OrdinalIgnoreCase);
        rows.Add(Evaluate("A2 replacement EXE moved in from a staging folder", "move-in", exe, approvedA, Enforce(exe),
            "match", "no-match", "n/a", "contained",
            $"moved file keeps its old ACL; container grant present on the EXE: {movedExeHasGrant}"));

        // Same trick on a file the container has to read itself: the program's own module.
        var dllPath = Path.Combine(app, "ProbeApp.dll");
        var stagedDll = Path.Combine(staging, "ProbeApp.dll");
        File.Copy(Path.Combine(build, "ProbeApp.dll"), stagedDll, overwrite: true);
        File.Delete(dllPath);
        File.Move(stagedDll, dllPath);
        var movedDllHasGrant = Sddl(dllPath).Contains(container.Sid.Value, StringComparison.OrdinalIgnoreCase);
        rows.Add(Evaluate("A2b module (identical bytes) moved in from a staging folder", "move-in", exe, approvedA, Enforce(exe),
            "match", "no-match", "n/a", "launch-failed",
            $"container grant present on the moved DLL: {movedDllHasGrant}"));

        // Engine duty after an update: re-apply the grant (propagation rewrites inherited ACEs on the new file).
        // Kept for the rest of the test: disposing it would remove the container's access to the folder.
        using var grantAppAgain = AclGrant.Apply(app, container.Sid, Rights.Read);
        rows.Add(Evaluate("A3 same files after the grant is re-applied", "re-grant", exe, approvedA, Enforce(exe),
            "match", "no-match", "n/a", "contained"));

        // ------------------------------------------------------------------ series B: signed program
        var signedV1 = MakeVariant("b0-v1-signed-A", true, pubA);
        Install(signedV1, "delete+copy", exe);
        var idB0 = ProgramIdentity.Compute(exe);
        var approvedB = new Rules(IdentityRule.ByPath(idB0), IdentityRule.ByHash(idB0), IdentityRule.ByPublisher(idB0, allowUntrustedChain: true));
        rows.Add(Evaluate("B0 approved program, signed by publisher A", "initial install", exe, approvedB, Enforce(exe),
            "match", "match", "match", "contained"));

        var signedV2 = MakeVariant("b1-v2-signed-A", true, pubA);
        Install(signedV2, "delete+copy", exe);
        rows.Add(Evaluate("B1 legitimate update: new version, same publisher", "delete+copy", exe, approvedB, Enforce(exe),
            "match", "no-match", "match", "contained",
            "hash rule needs re-approval; publisher rule follows the update"));

        var signedByB = MakeVariant("b2-signed-B", true, pubB);
        Install(signedByB, "delete+copy", exe);
        rows.Add(Evaluate("B2 replacement signed by a different publisher", "delete+copy", exe, approvedB, Enforce(exe),
            "match", "no-match", "no-match", "contained",
            "path rule still matches; only hash and publisher rules notice"));

        var tampered = Path.Combine(bins, "b3-tampered.exe");
        File.Copy(signedV1, tampered, overwrite: true);
        FileBytes.FlipByte(tampered);
        Install(tampered, "delete+copy", exe);
        var tamperedIdentity = ProgramIdentity.Compute(exe);
        rows.Add(Evaluate("B3 signed file altered after signing (not launched)", "delete+copy", exe, approvedB, ("not-run", "not launched: the altered file is only used to test identity"),
            "match", "no-match", "no-match", "not-run",
            $"signature state {tamperedIdentity.Signature.State}; signer certificate still readable but not accepted"));

        Install(variantA1, "delete+copy", exe); // unsigned binary replaces the signed one
        rows.Add(Evaluate("B4 signature stripped: unsigned binary replaces the signed one", "delete+copy", exe, approvedB, Enforce(exe),
            "match", "no-match", "no-match", "contained"));

        // Copy of the approved signed file at another path.
        var copyExe = Path.Combine(app2, "ProbeApp.exe");
        Install(signedV1, "delete+copy", copyExe);
        rows.Add(Evaluate("B5 identical copy of the approved file at another path", "copy to app2", copyExe, approvedB, Enforce(copyExe),
            "no-match", "match", "match", "contained",
            "a path-only rule is bypassed by copying; hash and publisher rules are not"));

        // Updater replaces a module next to an unchanged EXE.
        Install(signedV1, "delete+copy", exe);
        var dll = Path.Combine(app, "ProbeApp.dll");
        var dllBefore = ProgramIdentity.Compute(dll).Sha256;
        var dllNew = Path.Combine(bins, "ProbeApp.dll");
        FileBytes.AppendVariant(Path.Combine(build, "ProbeApp.dll"), dllNew, "dll-update");
        File.Delete(dll);
        File.Copy(dllNew, dll);
        var dllAfter = ProgramIdentity.Compute(dll).Sha256;
        rows.Add(Evaluate("B6 module next to the EXE replaced, EXE untouched", "replace ProbeApp.dll", exe, approvedB, Enforce(exe),
            "match", "match", "match", "contained",
            $"module hash changed ({dllBefore[..12]} -> {dllAfter[..12]}) while every identity of the EXE is unchanged: identity must cover the files the program loads"));
        Assert.NotEqual(dllBefore, dllAfter);
        File.Delete(dll);
        File.Copy(Path.Combine(build, "ProbeApp.dll"), dll);

        // ------------------------------------------------------------------ R1: update while the program runs
        Install(signedV1, "delete+copy", exe);
        var ready = Path.Combine(allowed, "ready.txt");
        if (File.Exists(ready)) File.Delete(ready);
        var sleeper = Task.Run(() => container.Run(exe, ["sleep", "--seconds", "25", "--ready", ready], env, 60000, null));
        int pid = 0;
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (DateTime.UtcNow < deadline && pid == 0)
            {
                try { if (File.Exists(ready)) int.TryParse(File.ReadAllText(ready).Trim(), out pid); } catch (IOException) { }
                if (pid == 0) Thread.Sleep(100);
            }
            Assert.True(pid != 0, "the contained program did not report that it was running");

            string TryDo(Action a)
            {
                try { a(); return "SUCCEEDED"; }
                catch (Exception e) { return $"blocked ({e.GetType().Name} 0x{e.HResult:X8})"; }
            }

            var tokenWhileRunning = ContainerHelper.ProcessToken(pid);
            var overwrite = TryDo(() => File.Copy(signedV2, exe, overwrite: true));
            var hashAfterOverwrite = ProgramIdentity.Compute(exe).Sha256;
            var delete = TryDo(() => File.Delete(exe));
            var stillThere = File.Exists(exe);
            var rename = TryDo(() => File.Move(exe, exe + ".old"));
            var putNew = TryDo(() => File.Copy(signedV2, exe));

            string runningImage;
            try { runningImage = Process.GetProcessById(pid).MainModule?.FileName ?? "(none)"; }
            catch (Exception e) { runningImage = $"(unreadable: {e.GetType().Name})"; }
            var runningHash = File.Exists(runningImage) ? ProgramIdentity.Compute(runningImage).Sha256[..12] : "-";
            var tokenAfterReplace = ContainerHelper.ProcessToken(pid);

            var finishedOk = false;
            try
            {
                if (sleeper.Wait(40000)) finishedOk = ContainerHelper.Parse(sleeper.Result).Success;
            }
            catch (Exception) { /* leaves finishedOk false: the running program did not end normally */ }

            var observationsOk =
                tokenWhileRunning == "container" && tokenAfterReplace == "container"
                && overwrite.StartsWith("blocked") && hashAfterOverwrite == idB0.Sha256
                && delete.StartsWith("blocked") && stillThere
                && rename == "SUCCEEDED" && putNew == "SUCCEEDED"
                && finishedOk;

            var next = Enforce(exe); // a fresh launch of the file now at the path
            var enforcement = observationsOk ? next : ("OBSERVATION-MISMATCH", next.Detail);
            var extra =
                $"while running: overwrite {overwrite}; delete {delete}; rename-away {rename}; new file at original path {putNew}; " +
                $"running process token before/after replacement {tokenWhileRunning}/{tokenAfterReplace}; running image reported as '{runningImage}' (sha256 {runningHash}); " +
                $"running program finished normally: {finishedOk}";
            rows.Add(Evaluate("R1 update while the program is running (rename-away trick)", "rename running EXE, put new file at its path", exe, approvedB, enforcement,
                "match", "no-match", "match", "contained", extra));
        }
        finally
        {
            if (pid != 0) { try { Process.GetProcessById(pid).Kill(); } catch { /* already gone */ } }
        }

        // ------------------------------------------------------------------ report
        var sb = new StringBuilder();
        sb.AppendLine("# 1b software update and identity");
        sb.AppendLine();
        sb.AppendLine($"Generated {DateTime.UtcNow:u}. {rows.Count} rows, {rows.Count(r => !r.Ok)} mismatches against expectations.");
        sb.AppendLine();
        sb.AppendLine("Rule columns: an approved path / hash / publisher rule (made from the approved file of the series) against the program now at the path. n/a = the approved file has no signer.");
        sb.AppendLine("Enforcement: contained = launched through the AppContainer, token is the container, allowed read worked, forbidden read and create were blocked, forbidden file and its ACL unchanged on disk. launch-failed = the container could not start the program (fail-safe). not-run = identity-only row.");
        sb.AppendLine("Self-signed test publishers are not in any trust store, so signed rows report SignedUntrustedChain and the publisher rule is evaluated with the test-only AllowUntrustedChain flag.");
        sb.AppendLine();
        sb.AppendLine("| scenario | how installed | path rule | hash rule | publisher rule | enforcement | ok | detail |");
        sb.AppendLine("|---|---|---|---|---|---|---|---|");
        foreach (var r in rows)
            sb.AppendLine($"| {r.Scenario} | {r.Method} | {r.PathRule} | {r.HashRule} | {r.PublisherRule} | {r.Enforcement} | {(r.Ok ? "yes" : "NO (expected " + r.ExpPath + "/" + r.ExpHash + "/" + r.ExpPublisher + "/" + r.ExpEnforcement + ")")} | {r.Detail.Replace("|", "/")} |");
        var path = FindingsReport.Write("b2-update-identity.md", sb.ToString());

        var bad = rows.Where(r => !r.Ok).ToList();
        Assert.True(bad.Count == 0,
            $"{bad.Count} of {rows.Count} rows differ from what the Windows access model and the identity rules predict (table: {path}):\n" +
            string.Join("\n", bad.Select(r => $"  {r.Scenario}: got {r.PathRule}/{r.HashRule}/{r.PublisherRule}/{r.Enforcement}, expected {r.ExpPath}/{r.ExpHash}/{r.ExpPublisher}/{r.ExpEnforcement}. {r.Detail}")));
    }
}
