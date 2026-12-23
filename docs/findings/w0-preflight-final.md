# 3.0 - Preflight (read only) - summary

Run on the main machine, Windows 11 Pro build 26200, elevated. Verdict: READY for 3.1. 16/16 checks OK. Nothing was created or changed.

- BFE running; three firewall profiles enabled (recorded, not changed).
- Baseline: 1030 filters, all parsed with ids; 0 of ours; our provider and sublayer absent.
- Seven foreign providers are referenced by existing filters (not identified by name; not touched).
- Internet connection works (control). Sample loopback test port: 57339 (mechanism demo only).
- `netsh wfp capture` help is available; capture not started.

## Finding: engine access works from .NET but not from PowerShell 5.1
`FwpmEngineOpen0` returned 0x32 (ERROR_NOT_SUPPORTED) from PowerShell 5.1 for all 30 argument combinations (`w0-engine-diag.md`),
and 0x0 from a .NET 10 host for authn 10 and default, 0x32 for authn 9 and 0 (`w0-engine-diag-dotnet.md`).
The cause is UNKNOWN and was not investigated. Consequence: all WFP engine access is done from .NET (`tools/MgWfp`); PowerShell only orchestrates.

## Not yet proven
- `MgWfp rollback --execute` (delete path) has not run; no object of ours exists. It is exercised in 3.1.
- The filter-delete path (parse of our filter ids, `FwpmFilterDeleteById0`) cannot be exercised without a filter (see 3.1b).
