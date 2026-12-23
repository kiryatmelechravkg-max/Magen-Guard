# Phase 2 plan: compatibility of real applications (proposal, not yet approved)

Goal: report, per software family, what runs in an AppContainer with no capabilities, what needs a known grant pattern, and what does not
run, with the exact reason. No single threshold. No product features; the harness only launches, observes and reports.

## Method
1. Programs run from where they are installed (Program Files is readable by ALL APPLICATION PACKAGES, so no copying and no admin step
   for the test). A manifest (`compat/apps.json`) lists candidate exe paths per program; programs not found are reported E (not installed), not skipped silently.
2. Two runs per program, same harness as A1-A2/1c (container token, forbidden folder blocked, disk checked):
   - bare: container with Read on the program folder only. Records what breaks first.
   - standard pattern: bare + one private writable data folder (Read/Write grant) with APPDATA, LOCALAPPDATA, TEMP, TMP and HOME pointed at it.
     Anything that works only with the pattern is category B and the pattern is written down.
3. Per-program function checks that need no mouse or keyboard (computer control is not available on this plan):
   - every program: starts, stays alive 15 s, creates a window if it is a GUI program (window found by process id from outside), no crash exit code,
     all its child processes carry the container token.
   - CLI-capable programs: a real function with output in the allowed folder (7-Zip archive and extract, Python script writing a file,
     LibreOffice headless convert to PDF, Chrome/Firefox headless dump or screenshot, VLC play-and-exit with dummy outputs).
   - Editors: open a file from the allowed folder and verify the window title shows its name.
4. Failure diagnosis: Windows built-in file trace (logman with the Microsoft-Windows-Kernel-File provider, decoded with tracerpt) filtered to the
   program's processes, listing paths that returned ACCESS_DENIED. Process Monitor is not needed. Event Log crash entries are attached.
5. Network is not granted (no capability). A function that needs the network is reported as "needs network (by design)" and is kept apart from real incompatibility; granting it belongs to the WFP and combination tracks.

## Categories (as in poc-plan.md)
A works fully · B works with a describable grant pattern · C partial (what fails is named) · D does not run (exact reason) · E could not be assessed.

## Candidate programs by family
| family | candidates | function checked | expectation to test, not assume |
|---|---|---|---|
| classic Win32 | Notepad++, 7-Zip, PuTTY | window, file open; 7z archive and extract; plink version | likely A or B (settings folder) |
| .NET / WPF | Paint.NET | window, open image from allowed folder | needs writable data folder |
| Electron | VS Code | window, child processes (GPU, renderer) in container, open file | Chromium sandbox inside AppContainer unknown |
| browsers with own sandbox | Chrome, Firefox | headless dump, window | own sandbox may refuse to start inside a container: record exactly, do not use --no-sandbox |
| media / GPU | VLC | play-and-exit with dummy and with default video output | GPU path unknown |
| runtimes | Python | script writes file, imports, subprocess | spawn and temp folders |
| COM-heavy | LibreOffice | headless convert | COM/WMI access was blocked in 1c |
| auto-updater / version folders | one with its own updater (for example the Electron or Chrome updater found above) | update attempt from inside the container | per-user updaters write outside the program folder |

## Needed from the user
- Which of the candidates are installed or can be installed (the list can shrink; a family with no program is reported E).
- Confirmation that no program is installed only for the test if it needs admin rights beyond a normal installer.
- The harness never changes a program's own files, never disables a program's sandbox and never adds grants outside the test workspace and the program folder.
