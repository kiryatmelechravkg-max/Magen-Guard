using MagenGuard.Baseline.Tests;
using Xunit;

namespace MagenGuard.AppContainer.Tests;

// Phase 2.0: can the built-in file trace be trusted to name the files a contained program was denied?
// Never fails because the trace is unavailable (that only means failure reasons stay "unconfirmed"); it records what was seen so the decoder can be corrected.
public class DiagnosticsValidationTests
{
    [AdminWindowsFact]
    public void The_file_trace_is_validated_against_a_known_forbidden_access()
    {
        var verdict = DiagValidation.Result;
        var text = "# Phase 2.0: file trace validation\n\n" +
                   $"Generated {DateTime.UtcNow:u}.\n\n" +
                   $"Verdict: {(verdict.Usable ? "USABLE: the trace showed the forbidden open of a contained process as access denied" : "NOT USABLE: diagnoses in the program reports are marked unconfirmed")}\n\n" +
                   verdict.Report;
        var path = FindingsReport.Write("p2-diagnostics.md", text);
        Assert.True(File.Exists(path));
    }
}
