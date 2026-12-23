# 1b analysis: software update and identity

Final run: 17/17 baseline, 15/15 AppContainer (13 update rows, 0 mismatches; identity-state and cache tests green).
Files: b2-update-identity-final.md, b2-run1-identity-states.md, b2-run1-identity-cache.md (run 1 of update table kept as b2-run1-update-identity.md).

## What was established
1. AppContainer enforcement does not depend on the file's identity. Every replacement at the same path that could be launched (different binary, update, other publisher, signature stripped, copy, replaced module, update while running) was contained: container token, allowed read ok, forbidden read/create blocked (win32 5), forbidden file and its ACL unchanged on disk.
2. Identity is three different questions:
   - path rule: matches any file placed at the path (A1, B2, B4): approval is inherited by whatever replaces the program. Bypassed by a copy elsewhere (B5).
   - hash rule: follows exactly one build; every legitimate update needs re-approval (B1).
   - publisher rule: follows legitimate updates (B1), rejects other publishers (B2), altered files (B3), stripped signatures (B4). Only meaningful when the signature verifies: an altered file still carries the signer certificate (DigestMismatch).
3. Signature states told apart on this machine: Unsigned, Trusted (Microsoft dotnet.exe copy), SignedUntrustedChain (self-signed, kept out of every store), DigestMismatch (one byte changed). No trust store was changed.
4. Update while running: overwrite blocked (0x80070020), delete blocked (0x80070005), rename-away then new file at the path allowed. The running process stayed in the container.
5. Files the container itself loads need the grant (A2b). A module moved in from a staging folder kept its old ACL, with identical bytes the program could not start (host crash, exit code -532462766 = 0xE0434352, no output); after the grant was re-applied (A3) the same files worked. Only the ACL differed, so the ACL is the cause. The exception text was not captured, so the exact failing call is not established.
6. The EXE itself does not need the grant: a moved-in EXE with no container ACE launched and was contained (A2). Run 1 predicted the opposite; the prediction was wrong, the expectation was corrected, and A2b was added to test the explanation. Likely reason (not verified): the image file is opened by the process that creates the container process.

## Consequences for the design
- Containment must be applied at launch (the launcher chooses the profile). Identity decides whether the launcher recognizes a program as approved; it is not what keeps it contained.
- Policy identity should be publisher+product with hash recorded, never path alone; a path rule must be treated as a location, not an identity. Unsigned programs can only be identified by hash (every update = re-approval) or by location (trust transfer to whatever is placed there): the product has to show this to the user.
- After any update the engine must re-apply grants on the program folder (moved-in files keep old ACLs), and identity must cover the files the program loads, not only the EXE (B6).
- Identity caches must not rely on size and modification time (same size and time after a one-byte change: only the hash differed).
- A running process must be identified through the process itself, not by hashing the file at its recorded path: after the rename-away trick the recorded path holds the new file (R1: reported image path -> hash of the NEW file, while the running program was the old one). Matters for the path-based WFP phase.
- Self-signed test publishers exercise the logic, but a real deployment accepts only Trusted. The tests show the rule does not match self-signed files without the test-only flag.

## Not tested
Real updaters (MSI, side-by-side version folders, per-user updaters that run outside the container), files signed by catalog (system files report Unsigned by embedded signature), Trusted chain on a launched program, expired or revoked certificates and timestamps, updates in admin-owned folders, Windows 10 and other builds, SmartScreen/AppLocker, the unverified hypothesis in point 6.
