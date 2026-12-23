// MgWfp: Phase 3 engine access from a .NET host (PowerShell 5.1 could not open the engine on this machine: 0x32).
//   state                 read-only: engine open, our provider/sublayer, our filters (from a netsh dump)
//   rollback              read-only list of what would be removed
//   rollback --execute    deletes ONLY filters whose providerKey is ours, then our sublayer, then our provider
// Never touches Windows Firewall, BFE, audit policy, or any foreign provider.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Xml;

static class Fwp
{
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] public static extern uint FwpmEngineOpen0(string? server, uint authn, IntPtr ident, IntPtr session, out IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr h);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerGetByKey0(IntPtr h, ref Guid key, out IntPtr p);
    [DllImport("fwpuclnt.dll")] public static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteById0(IntPtr h, ulong id);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr h, ref Guid key);
    [DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr h, ref Guid key);
}

static class Program
{
    static readonly Guid ProviderKey = Guid.Parse("8ab45476-6864-4b0f-ab8a-6a6e4981a4d9");
    static readonly Guid SublayerKey = Guid.Parse("f85f17d7-7a5d-4afe-9e03-297ff96e36ec");

    static string Lookup(IntPtr engine, bool provider)
    {
        IntPtr p;
        Guid g = provider ? ProviderKey : SublayerKey;
        uint rc = provider ? Fwp.FwpmProviderGetByKey0(engine, ref g, out p) : Fwp.FwpmSubLayerGetByKey0(engine, ref g, out p);
        if (rc == 0) { Fwp.FwpmFreeMemory0(ref p); return "present"; }
        if (rc == 0x80320005 || rc == 0x80320007) return "absent";
        return $"error 0x{rc:X8}";
    }

    // Returns (total filters in dump, ids of filters whose providerKey is ours, items with id)
    static (int total, List<ulong> ours, int withId) Dump(string file)
    {
        var psi = new ProcessStartInfo("netsh.exe", $"wfp show filters file=\"{file}\"") { RedirectStandardOutput = true, UseShellExecute = false };
        using (var pr = Process.Start(psi)!) { pr.StandardOutput.ReadToEnd(); pr.WaitForExit(); }
        var doc = new XmlDocument(); doc.Load(file);
        var items = doc.SelectNodes("//*[local-name()='filterKey']/parent::*")!;
        var ours = new List<ulong>(); int withId = 0;
        foreach (XmlNode it in items)
        {
            var idN = it.SelectSingleNode("*[local-name()='filterId']");
            var pk = it.SelectSingleNode("*[local-name()='providerKey']");
            if (idN != null) withId++;
            if (idN != null && pk != null && Guid.TryParse(pk.InnerText.Trim('{', '}'), out var g) && g == ProviderKey) ours.Add(ulong.Parse(idN.InnerText));
        }
        return (items.Count, ours, withId);
    }

    static int Main(string[] args)
    {
        string cmd = args.Length > 0 ? args[0] : "state";
        bool execute = args.Contains("--execute");
        var tmp = Path.Combine(Path.GetTempPath(), $"mgwfp-{Environment.ProcessId}.xml");
        uint rc = 1; IntPtr engine = IntPtr.Zero;
        foreach (uint authn in new uint[] { 10, 0xFFFFFFFF }) { rc = Fwp.FwpmEngineOpen0(null, authn, IntPtr.Zero, IntPtr.Zero, out engine); if (rc == 0) break; }
        if (rc != 0) { Console.WriteLine($"engine=FAILED 0x{rc:X8}"); return 3; }
        try
        {
            Console.WriteLine("engine=open");
            Console.WriteLine($"provider={Lookup(engine, true)}");
            Console.WriteLine($"sublayer={Lookup(engine, false)}");
            var d = Dump(tmp);
            Console.WriteLine($"filters_total={d.total} filters_with_id={d.withId} filters_ours={d.ours.Count}");
            bool clean = d.ours.Count == 0 && Lookup(engine, true) == "absent" && Lookup(engine, false) == "absent";
            if (cmd == "rollback" && execute)
            {
                foreach (var id in d.ours) Console.WriteLine($"delete filter {id}: 0x{Fwp.FwpmFilterDeleteById0(engine, id):X8}");
                var sg = SublayerKey; Console.WriteLine($"delete sublayer: 0x{Fwp.FwpmSubLayerDeleteByKey0(engine, ref sg):X8}");
                var pg = ProviderKey; Console.WriteLine($"delete provider: 0x{Fwp.FwpmProviderDeleteByKey0(engine, ref pg):X8}");
                var a = Dump(tmp);
                bool after = a.ours.Count == 0 && Lookup(engine, true) == "absent" && Lookup(engine, false) == "absent";
                Console.WriteLine($"after: filters_ours={a.ours.Count} provider={Lookup(engine, true)} sublayer={Lookup(engine, false)} clean={after}");
                return after ? 0 : 1;
            }
            if (cmd == "rollback") Console.WriteLine("LIST ONLY (no --execute). Nothing changed.");
            Console.WriteLine($"clean={clean}");
            return clean ? 0 : 1;
        }
        finally { Fwp.FwpmEngineClose0(engine); try { File.Delete(tmp); } catch { } }
    }
}
