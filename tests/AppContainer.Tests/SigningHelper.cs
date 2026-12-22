using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using MagenGuard.Baseline.Tests;

namespace MagenGuard.AppContainer.Tests;

// A throw-away publisher: a self-signed code-signing certificate kept only in a PFX file inside the test workspace.
// Nothing is installed in any certificate store, so the machine's trust is never changed or weakened. Because of that
// the chain is NOT trusted, and verification reports SignedUntrustedChain; trusted-chain behavior is covered with a
// real Microsoft-signed file instead.
internal sealed class TestPublisher
{
    public string Name { get; }
    public string PfxPath { get; }
    public string Thumbprint { get; }

    private TestPublisher(string name, string pfxPath, string thumbprint)
    {
        Name = name;
        PfxPath = pfxPath;
        Thumbprint = thumbprint;
    }

    public static TestPublisher Create(string directory, string name)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}, O=Magen Guard POC", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, critical: true));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        var pfx = Path.Combine(directory, name.Replace(' ', '-') + ".pfx");
        File.WriteAllBytes(pfx, cert.Export(X509ContentType.Pfx));
        return new TestPublisher(name, pfx, cert.Thumbprint);
    }

    // Embeds an Authenticode signature in the file. Returns PowerShell's own status text (UnknownError / untrusted root is expected).
    public string Sign(string exe)
    {
        var r = Tool.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            $"$c = Get-PfxCertificate -FilePath '{PfxPath}'; " +
            $"$r = Set-AuthenticodeSignature -FilePath '{exe}' -Certificate $c -HashAlgorithm SHA256; " +
            "$r.Status.ToString() + ' | ' + $r.StatusMessage");
        return r.Output.Replace("\r", " ").Replace("\n", " ").Trim();
    }
}

internal static class FileBytes
{
    // A different binary that still runs: the original plus trailing bytes the loader ignores.
    public static void AppendVariant(string source, string target, string tag)
    {
        File.Copy(source, target, overwrite: true);
        using var fs = new FileStream(target, FileMode.Append, FileAccess.Write);
        var bytes = Encoding.UTF8.GetBytes(("MG-VARIANT-" + tag).PadRight(64, '.'));
        fs.Write(bytes, 0, bytes.Length);
    }

    // Flips one byte a quarter of the way in: inside the code/data, away from the headers and from the signature at the end.
    public static void FlipByte(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite);
        fs.Position = fs.Length / 4;
        var b = fs.ReadByte();
        fs.Position = fs.Length / 4;
        fs.WriteByte((byte)(b ^ 0xFF));
    }
}

internal static class FindingsReport
{
    public static string Write(string fileName, string content)
    {
        var dir = Path.Combine(Repo.Root, "artifacts", "findings");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, fileName);
        File.WriteAllText(path, content, Encoding.UTF8);
        return path;
    }
}
