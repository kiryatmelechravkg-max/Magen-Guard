# 1c analysis: children of a contained process

Final run: 10 rows, 0 violations, 17/17 baseline, 12/12 AppContainer (A1 222/222 again once test classes run serially).

## Answers
1. Do children inherit the container? Yes. direct, cmd-file, shellexecute-cmd, powershell-start-process: child token = same AppContainer, integrity 4096, not elevated.
2. Can a process be started outside the container? No method found. 8 launchers tried.
   - wmi-create: blocked, "Access to a CIM resource was not available" (control outside container: child appeared).
   - schtasks: blocked, "Class not registered" on create and run (control: child appeared).
   - cmd-start: `start` created `cmd /K run.cmd`, alive and stuck, token=container, no result file. Not an escape (it also holds the parent's output pipe open).
   - explorer: exit 1, no child, no survivor within 10 s; control outside the container did start a child. Weakest row: only a non-zero exit explains it.
3. Persistence: HKCU Run and Startup folder writes blocked.

## Harness lessons
- "No child" is not evidence by itself: needs an error and a control outside the container (the first control watched the wrong file and made every row look unmeasured).
- Detached children can hold a pipe open forever; readers need timeouts, controls use no pipes.
- Test classes must run serially (parallel run lost one A1 cell).
- Attribute leftover processes by their token, not by assumption.

## Not tested
runas/UAC, COM elevation monikers, DLL planting in shared folders, parent-PID spoofing, a different Windows build.
