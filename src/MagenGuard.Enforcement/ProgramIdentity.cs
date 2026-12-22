using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace MagenGuard.Enforcement;

// How a program can be recognized. A policy may refer to a program by where it is (path), what it is (hash) or who made it (publisher).
// These are three different questions and they change differently when software is updated, replaced or copied.
public enum SignatureState
{
    Unsigned,             // no embedded Authenticode signature
    Trusted,              // signature valid and chains to a root trusted on this machine
    SignedUntrustedChain, // signature present, digest not shown to be wrong, but the chain is not trusted (for example a self-signed test certificate)
    DigestMismatch,       // signed, but the file no longer matches its signed digest (tampered after signing)
    Other,                // anything else (expired, revoked, unsupported file type, ...): see HResult
}

public sealed record SignatureInfo(SignatureState State, uint HResult, string? SignerThumbprint, string? SignerSubject);

[SupportedOSPlatform("windows")]
public sealed record ProgramIdentity(string FinalPath, string Sha256, long Size, string StatKey, SignatureInfo Signature)
{
    // FinalPath resolves junctions, symlinks and short names through the opened file, so two spellings of one file give one identity.
    // StatKey (size + last write time) is what a naive cache would use; it is here only so tests can show where it is not enough.
    public static ProgramIdentity Compute(string path)
    {
        using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var finalPath = FinalPathOf(handle);

        string hash;
        long size;
        using (var stream = new FileStream(new SafeFileHandle(handle.DangerousGetHandle(), ownsHandle: false), FileAccess.Read, 4096, false))
        {
            size = stream.Length;
            hash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }

        var info = new FileInfo(finalPath);
        var statKey = $"{info.Length}|{info.LastWriteTimeUtc.Ticks}";
        return new ProgramIdentity(finalPath, hash, size, statKey, SignatureVerifier.Verify(finalPath));
    }

    private static string FinalPathOf(SafeFileHandle handle)
    {
        var sb = new StringBuilder(1024);
        var n = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
        if (n == 0 || n >= sb.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error());
        var s = sb.ToString();
        if (s.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) return @"\\" + s[8..];
        if (s.StartsWith(@"\\?\", StringComparison.Ordinal)) return s[4..];
        return s;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder buffer, uint length, uint flags);
}

public enum RuleKind { Path, Hash, Publisher }

// Test model of "which approved identity does this program match". Not the product's policy engine.
[SupportedOSPlatform("windows")]
public sealed record IdentityRule(RuleKind Kind, string Value, bool AllowUntrustedChain = false)
{
    public static IdentityRule ByPath(ProgramIdentity id) => new(RuleKind.Path, id.FinalPath);
    public static IdentityRule ByHash(ProgramIdentity id) => new(RuleKind.Hash, id.Sha256);

    // allowUntrustedChain exists only so tests can use self-signed certificates without adding them to any trust store.
    public static IdentityRule ByPublisher(ProgramIdentity id, bool allowUntrustedChain) =>
        id.Signature.SignerThumbprint is { } t
            ? new IdentityRule(RuleKind.Publisher, t, allowUntrustedChain)
            : throw new InvalidOperationException("the program has no signer");

    public bool Matches(ProgramIdentity id) => Kind switch
    {
        RuleKind.Path => string.Equals(id.FinalPath, Value, StringComparison.OrdinalIgnoreCase),
        RuleKind.Hash => string.Equals(id.Sha256, Value, StringComparison.OrdinalIgnoreCase),
        // A publisher only counts when the signature itself holds up: a tampered file still carries its signer's certificate.
        RuleKind.Publisher => id.Signature.SignerThumbprint is { } t
                              && string.Equals(t, Value, StringComparison.OrdinalIgnoreCase)
                              && (id.Signature.State == SignatureState.Trusted
                                  || (AllowUntrustedChain && id.Signature.State == SignatureState.SignedUntrustedChain)),
        _ => false,
    };
}

[SupportedOSPlatform("windows")]
internal static class SignatureVerifier
{
    private const uint NoSignature = 0x800B0100;
    private const uint BadDigest = 0x80096010;
    private const uint UntrustedRoot = 0x800B0109;
    private const uint Chaining = 0x800B010A;

    public static SignatureInfo Verify(string path)
    {
        var hr = WinVerify(path);
        var state = hr switch
        {
            0 => SignatureState.Trusted,
            NoSignature => SignatureState.Unsigned,
            BadDigest => SignatureState.DigestMismatch,
            UntrustedRoot or Chaining => SignatureState.SignedUntrustedChain,
            _ => SignatureState.Other,
        };

        string? thumbprint = null, subject = null;
        if (state != SignatureState.Unsigned)
        {
            try
            {
                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
                thumbprint = cert.Thumbprint;
                subject = cert.Subject;
            }
            catch (CryptographicException) { /* no readable signer */ }
        }
        return new SignatureInfo(state, hr, thumbprint, subject);
    }

    // Offline check: no revocation lookups and no network retrieval, so a result never depends on connectivity.
    private static uint WinVerify(string path)
    {
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WintrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(new WintrustFileInfo { cbStruct = (uint)Marshal.SizeOf<WintrustFileInfo>(), pcwszFilePath = path }, pFile, false);
            var data = new WintrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WintrustData>(),
                dwUIChoice = 2,            // WTD_UI_NONE
                fdwRevocationChecks = 0,   // WTD_REVOKE_NONE
                dwUnionChoice = 1,         // WTD_CHOICE_FILE
                pFile = pFile,
                dwStateAction = 1,         // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x10 | 0x1000, // WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            var hwnd = new IntPtr(-1);
            var hr = WinVerifyTrust(hwnd, ref action, ref data);
            data.dwStateAction = 2;    // WTD_STATEACTION_CLOSE
            WinVerifyTrust(hwnd, ref action, ref data);
            return unchecked((uint)hr);
        }
        finally
        {
            Marshal.DestroyStructure<WintrustFileInfo>(pFile);
            Marshal.FreeHGlobal(pFile);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WintrustFileInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WintrustData data);
}
