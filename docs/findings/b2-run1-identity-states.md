# 1b identity: signature states and publisher rule

Generated 2026-12-22 04:43:09Z. Self-signed test certificates live only in PFX files in the test workspace; no certificate store was modified.

| file | expected state | observed state | HRESULT | signer | ok | note |
|---|---|---|---|---|---|---|
| unsigned apphost | Unsigned | Unsigned | 0x800B0100 | - | yes |  |
| signed by test publisher A | SignedUntrustedChain | SignedUntrustedChain | 0x800B0109 | CN=MG Test Publisher A, O=Magen Guard POC | yes | self-signed; certificate kept out of every store |
| signed by test publisher B | SignedUntrustedChain | SignedUntrustedChain | 0x800B0109 | CN=MG Test Publisher B, O=Magen Guard POC | yes | same program, different signer |
| A-signed, one byte changed afterwards | DigestMismatch | DigestMismatch | 0x80096010 | CN=MG Test Publisher A, O=Magen Guard POC | yes | signer certificate is still readable from the file |
| dotnet.exe as shipped by Microsoft (copy) | Trusted | Trusted | 0x00000000 | CN=.NET, O=Microsoft Corporation, L=Redmond, S=Washington, C=US | yes | embedded signature, chains to a root trusted on this machine |
| Microsoft-signed, one byte changed | DigestMismatch | DigestMismatch | 0x80096010 | CN=.NET, O=Microsoft Corporation, L=Redmond, S=Washington, C=US | yes |  |

| publisher rule check | expected match | observed match | ok |
|---|---|---|---|
| publisher rule A vs A-signed file | True | True | yes |
| publisher rule A vs B-signed file | False | False | yes |
| publisher rule A vs A-signed file with one byte changed | False | False | yes |
| publisher rule A vs unsigned file | False | False | yes |
| publisher rule A WITHOUT allowing untrusted chains vs A-signed file (what a real deployment does) | False | False | yes |

Signing output: sign A: UnknownError | A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider // sign B: UnknownError | A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider
