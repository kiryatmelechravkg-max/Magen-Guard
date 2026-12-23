# Phase 2 plan: compatibility of real applications (v2, awaiting approval)

Scope: the three programs already installed on the test machine: 7-Zip 26.06, VLC 3.0.24, Google Chrome 159. Nothing is downloaded or installed.
No product features, no UI. The harness launches, observes and reports; it never changes a program's files and never disables a program's own sandbox.

## What this can and cannot say
- One program per family is one sample, not the family. Results are reported per program; the family label says which family the sample represents.
- Families with no installed program are reported E (not tested), explicitly, in the final table:

| family | sample | status |
|---|---|---|
| classic Win32 | 7-Zip | tested (one sample) |
| media / GPU | VLC | tested (one sample; GPU rendering is only exercised through window creation, no video sample is played) |
| browser with its own sandbox | Chrome | tested (one sample) |
| .NET / WPF | none | E, not tested |
| Electron | none (Chrome is Chromium but is not Electron and does not stand in for it) | E, not tested |
| runtimes (Python and similar) | none | E, not tested |
| COM-heavy (office suites) | none | E, not tested |
| programs with their own updater / version folders | Chrome has one, but its updater is not exercised | E, not tested |

## Categories
A works fully · B works with a describable grant pattern · C partial (what fails is named) · D does not run (exact reason) · E could not be assessed.

## Method
1. Discovery: the exe paths are taken from the machine (known install locations, then the registry App Paths). A program found twice or not found is reported, not guessed.
2. Two runs per program, with the harness used in A1-A2, 1b and 1c (container token checked from outside, forbidden folder blocked, disk and ACL checked):
   - bare: container with no extra grant. Program Files is readable by ALL APPLICATION PACKAGES, so 7-Zip and VLC need none. A program in a per-user folder (Chrome can be installed that way) gets a Read grant on its own folder, through the existing fail-closed grant code, and the ACL is verified identical to the original after the test.
   - standard pattern: bare + one private data folder (Read/Write grant, inside the test workspace) with APPDATA, LOCALAPPDATA, TEMP and TMP pointed at it. What works only with the pattern is B and the pattern is written down. For Chrome the data folder is also given with `--user-data-dir`.
3. Function checks (no mouse or keyboard; computer control is not available on this plan). Each has an independent proof made by the harness, not by the program:
   - every program: starts, stays alive 15 s, no crash exit code, window found from outside by process id for GUI runs, and EVERY process in its tree (including renderer, GPU and helper processes) carries the container token. A pre-existing instance of the program makes the run invalid and is reported.
   - 7-Zip (`7z.exe`): create an archive of files from the allowed folder, test it, extract it; extracted files must have the SHA-256 of the originals. Then ask it to archive a file in the forbidden folder and to extract into the forbidden folder: both must fail and the disk must show nothing written. `7zFM.exe`: start, window, 15 s alive.
   - VLC: transcode a generated one-second WAV with the dummy interface to a second WAV in the allowed folder (the output is checked by the harness); play-and-exit with dummy outputs; a request to read a forbidden file must produce no output. GUI run with default video output: window and 15 s alive.
   - Chrome: headless `--dump-dom` of a local page whose script computes a value (proves the renderer ran); headless screenshot (file must be a valid PNG); a request for a `file://` page in the forbidden folder must not return its content; a windowed run: window, 15 s alive, tree tokens. Chrome's own sandbox stays on; no `--no-sandbox`. If Chrome refuses to start inside a container, that is the result, with its exact message.
4. Failure diagnosis. Step 0 validates the tool before it is trusted: Windows' built-in file tracing (logman with the Microsoft-Windows-Kernel-File provider, decoded with tracerpt) is run while a test probe inside the container attempts a forbidden read; only if the trace shows that denied attempt is the tool used for the programs. If it cannot, diagnosis is reported as unavailable and failures are described by exit code, captured output and the Windows Event Log, with the reason marked "unconfirmed". No guess is presented as a diagnosis.
5. Network is not granted (no capability). A function that needs the network is reported "needs network (by design)", apart from real incompatibility. Granting it belongs to the WFP and combination tracks.
6. Order: 2.0 harness, discovery and diagnostics validation; 2.1 7-Zip; 2.2 VLC; 2.3 Chrome. Each has its own timeouts; a hang in one program cannot stall the others, and leftovers are removed by tools\cleanup-poc.ps1.

## Report
One table per tested program: version, category, function checked, result, exact failure reason (confirmed or unconfirmed), fixable by a pattern or not. A final table lists all eight families with tested / E. No aggregate score.

## Requirements from the user for the run
1. Elevated PowerShell (the diagnostics need it), same command as before.
2. Close Chrome, VLC and 7-Zip completely before the run (Chrome hands a new window to a running instance, which would run outside the container and invalidate the measurement).
3. Be logged in on the interactive desktop with the screen unlocked. Windows of the three programs will appear and disappear for a few seconds. Do not interact with them.
4. Allow the test to add and then remove one permission entry for the container on a program folder where needed (only a per-user Chrome install is expected to need it). File contents of the programs are never touched.
5. Before I write the code, paste the output of the discovery one-liner (a read-only command, given in the message) so the test uses the real paths.
6. Expected run time: about 5 to 8 minutes, and the AppContainer test project grows accordingly.
