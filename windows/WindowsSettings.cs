using System;
using System.Collections.Generic;
using System.Linq;
using System.Xml.Linq;
using System.IO;
using System.Net.NetworkInformation;
using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Perimeter;

// Read-only reconciliation. Raw settings never leave this worker.
static class WindowsSettings
{
    const string Startup=@"Software\Microsoft\Windows\CurrentVersion\Run";
    const string Terminal=@"SYSTEM\CurrentControlSet\Control\Terminal Server";
    const string Firewall=@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    const string Internet=@"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    static string Value(RegistryKey root,string path,string name)
    {
        using var key=root.OpenSubKey(path);
        return key?.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? "";
    }
    static Dictionary<string,InventoryItem> AllowRules()
    {
        var entries=new Dictionary<string,InventoryItem>();
        using var key=Registry.LocalMachine.OpenSubKey(Firewall) ?? throw new IOException();
        foreach(string name in key.GetValueNames()){
            string value=key.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? throw new IOException();
            if(!(value.Contains("|Dir=In|") && value.Contains("|Active=TRUE|") && value.Contains("|Action=Allow|")))continue;
            if(entries.Count>=4096)throw new InvalidDataException();
            entries.Add(WindowsEvents.Digest(name),new(WindowsEvents.Digest(value),""));
        }
        return entries;
    }
    static string Fingerprint(IEnumerable<string> values)=>WindowsEvents.Digest(string.Join("\0",values.Order(StringComparer.Ordinal)));
    static string Protection()
    {
        dynamic policy=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2",true)!)!;
        try {
            int active=policy.CurrentProfileTypes;
            return string.Join(",",new[]{1,2,4}.Where(p=>(active&p)!=0).Select(p=>p+"="+policy.FirewallEnabled[p]));
        } finally {Marshal.ReleaseComObject((object)policy);}
    }
    public static void Read(Action<Observation> emit)
    {
        void Check(string title,Func<string> read,string detail,bool high=false)
        {
            var now=DateTimeOffset.UtcNow;
            try {
                var digest=WindowsEvents.Digest(read());
                emit(new(Signal.Snapshot,now,title,detail,digest,high));
                emit(new(Signal.Coverage,now,title,"Compared locally"));
            } catch(Exception){emit(new(Signal.Coverage,now,title,"Unavailable"));}
        }
        Inventory(emit,"Startup apps",StartupItems,"Check Task Manager → Startup apps and the Startup folders.");
        Inventory(emit,"Services",Services,"Check the service in Windows Services. A registration does not prove malicious activity.");
        Check("Remote Desktop settings",()=>Value(Registry.LocalMachine,Terminal,"fDenyTSConnections"),
            "The Windows Remote Desktop access setting changed. Check whether inbound access is enabled.",true);
        const string inbound="Inbound firewall rules";
        var at=DateTimeOffset.UtcNow;
        try {
            var rules=AllowRules();
            emit(new(Signal.Inventory,at,inbound,"Active inbound allow rules changed.",Entries:rules));
            emit(new(Signal.Coverage,at,inbound,$"{rules.Count} active inbound allow rules · compared locally"));
        } catch(Exception){emit(new(Signal.Coverage,at,inbound,"Incomplete · previous inventory retained"));}
        Check("Windows firewall",Protection,"The active network profile or its firewall status changed.",true);
        Check("Windows proxy",()=>Fingerprint(new[]{"ProxyEnable","ProxyServer","AutoConfigURL"}.Select(n=>n+"="+Value(Registry.CurrentUser,Internet,n))),
            "The current user’s proxy settings changed. Check VPN and proxy configuration.");
        Check("Windows DNS",()=>Fingerprint(NetworkInterface.GetAllNetworkInterfaces()
            .Where(n=>n.OperationalStatus==OperationalStatus.Up && n.NetworkInterfaceType!=NetworkInterfaceType.Loopback)
            .SelectMany(n=>n.GetIPProperties().DnsAddresses.Select((ip,i)=>n.Id+"|"+i+"|"+ip))),
            "DNS on an active Windows adapter changed. Wi-Fi and VPN changes can explain this.");
    }

    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern int NetLocalGroupGetMembers(string? server,string name,int level,out IntPtr buffer,
        int size,out int count,out int total,IntPtr resume);
    [DllImport("netapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern int NetApiBufferFree(IntPtr buffer);

    static string Administrators()
    {
        var group=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        string name=group.Translate(typeof(NTAccount)).Value.Split('\\').Last();
        int error=NetLocalGroupGetMembers(null,name,0,out var address,1024*1024,out int count,out _,IntPtr.Zero);
        try {
            if(error!=0 || count>4096)throw new IOException();
            return Fingerprint(Enumerable.Range(0,count).Select(i=>
                new SecurityIdentifier(Marshal.ReadIntPtr(address,i*IntPtr.Size)).Value));
        } finally {if(address!=IntPtr.Zero)NetApiBufferFree(address);}
    }
    internal static (string Id,InventoryItem Item) TaskEntry(string path,string xml)
    {
        if(string.IsNullOrWhiteSpace(path) || path.EndsWith('\\') || xml.Length>4*1024*1024)
            throw new InvalidDataException();
        int split=path.LastIndexOf('\\');
        string folder=split<0?"":path[..(split+1)];
        string taskClass=!folder.StartsWith('\\')?"unknown":
            folder.StartsWith(@"\Microsoft\Windows\",StringComparison.OrdinalIgnoreCase)?"windows_folder":"other_folder";

        var root=XElement.Parse(xml,LoadOptions.PreserveWhitespace);
        XNamespace ns=root.Name.Namespace;
        if(root.Name!=ns+"Task")throw new InvalidDataException();
        // Registration time may change on re-registration. Keep trigger boundaries and action data.
        root.Elements(ns+"RegistrationInfo").Elements(ns+"Date").Remove();
        string digest=WindowsEvents.Digest(root.ToString(SaveOptions.DisableFormatting));
        string actions=WindowsEvents.Digest(root.Element(ns+"Actions")?.ToString(SaveOptions.DisableFormatting)??"");
        return (WindowsEvents.Digest(path.ToUpperInvariant()),
            new InventoryItem(digest,Label(path[(split+1)..]),Raw:null,TaskClass:taskClass,ActionDigest:actions));
    }
    static Dictionary<string,InventoryItem> TaskInventory()
    {
        dynamic scheduler=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true)!)!;
        var definitions=new Dictionary<string,InventoryItem>();
        void Visit(dynamic folder,int depth){
            try {
                if(depth>16)throw new IOException();
                dynamic tasks=folder.GetTasks(1);
                try {
                    foreach(dynamic task in tasks){
                        try {
                            if(definitions.Count>=4096)throw new IOException();
                            var entry=TaskEntry((string)task.Path,(string)task.Xml);
                            definitions.Add(entry.Id,entry.Item);
                        } finally {Marshal.ReleaseComObject((object)task);}
                    }
                } finally {Marshal.ReleaseComObject((object)tasks);}
                dynamic children=folder.GetFolders(0);
                try {foreach(dynamic child in children)Visit(child,depth+1);}
                finally {Marshal.ReleaseComObject((object)children);}
            } finally {Marshal.ReleaseComObject((object)folder);}
        }
        try {
            scheduler.Connect();
            Visit(scheduler.GetFolder("\\"),0);
            return definitions;
        } finally {Marshal.ReleaseComObject((object)scheduler);}
    }
    public static void Extended(Action<Observation> emit)
    {
        var now=DateTimeOffset.UtcNow;
        const string admins="Local administrators";
        try {
            emit(new(Signal.Snapshot,now,admins,"Local administrator membership changed. Review accounts on this PC.",Administrators(),true));
            emit(new(Signal.Coverage,now,admins,"Compared readable entries"));
        } catch(Exception){emit(new(Signal.Coverage,now,admins,"Unavailable · previous comparison retained"));}

        now=DateTimeOffset.UtcNow;
        const string tasks="Scheduled tasks";
        try {
            var entries=TaskInventory();
            emit(new(Signal.Inventory,now,tasks,"Check Task Scheduler.",Entries:entries));
            emit(new(Signal.Coverage,now,tasks,$"{entries.Count} readable entries · compared locally"));
        } catch(Exception){emit(new(Signal.Coverage,now,tasks,"Incomplete · previous inventory retained"));}
    }

    static string Label(string name)=>new(name.Where(c=>!char.IsControl(c) && char.GetUnicodeCategory(c)!=
        System.Globalization.UnicodeCategory.Format).Take(64).ToArray());
    static void Inventory(Action<Observation> emit,string name,Func<IEnumerable<(string Id,string Value,string Name,string? Image)>> read,string help)
    {
        var now=DateTimeOffset.UtcNow;
        try {
            var entries=new Dictionary<string,InventoryItem>();
            foreach(var e in read()){
                if(entries.Count>=4096)throw new InvalidDataException();
                entries[WindowsEvents.Digest(e.Id)]=new(WindowsEvents.Digest(e.Value),Label(e.Name),
                    e.Id.Replace('\0',' ')+"\n"+e.Value[..Math.Min(4096,e.Value.Length)],
                    e.Image==null?null:ServiceRegistration.Parse(e.Name,e.Image));
            }
            emit(new(Signal.Inventory,now,name,help,Entries:entries));
            emit(new(Signal.Coverage,now,name,$"{entries.Count} entries · compared locally"));
        } catch(Exception){emit(new(Signal.Coverage,now,name,"Incomplete · previous inventory retained"));}
    }
    static IEnumerable<(string,string,string,string?)> Services()
    {
        using var services=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services") ?? throw new IOException();
        foreach(string name in services.GetSubKeyNames()){
            using var entry=services.OpenSubKey(name);
            if(entry?.GetValue("Type") is not int type || (type&0x30)==0)continue;
            string image=entry.GetValue("ImagePath",null,RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString()??"";
            yield return (name,"ImagePath = "+image+"\nStart = "+entry.GetValue("Start"),name,image);
        }
    }
    static IEnumerable<(string,string,string,string?)> StartupItems()
    {
        foreach(var root in new[]{Registry.CurrentUser,Registry.LocalMachine})
        foreach(string path in new[]{Startup,Startup+"Once",Startup.Replace(@"Software\",@"Software\WOW6432Node\"),Startup.Replace(@"Software\",@"Software\WOW6432Node\")+"Once"}){
            using var key=root.OpenSubKey(path);
            if(key==null)continue;
            foreach(string name in key.GetValueNames()){
                if(name=="OpenWrtPerimeterReports" && root==Registry.CurrentUser && path==Startup &&
                    key.GetValue(name)?.ToString()==$"\"{Environment.ProcessPath}\" --tray")continue;
                yield return (key.Name+"\0"+name,key.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString()??"",name,null);
            }
        }
        foreach(var folder in new[]{Environment.SpecialFolder.Startup,Environment.SpecialFolder.CommonStartup}){
            string dir=Environment.GetFolderPath(folder);
            if(!Directory.Exists(dir))continue;
            foreach(string path in Directory.EnumerateFiles(dir)){
                string name=Path.GetFileName(path);
                if(name.Equals("desktop.ini",StringComparison.OrdinalIgnoreCase))continue;
                yield return (folder+"\0"+name,"Last write UTC = "+File.GetLastWriteTimeUtc(path).ToString("O"),name,null);
            }
        }
    }
}
