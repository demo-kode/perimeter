using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace Perimeter;

static class WindowsEvents
{
    public static readonly (string Name,string Channel,string Ids)[] Feeds=[
        ("Services","System","7045"),
        ("Tasks","Microsoft-Windows-TaskScheduler/Operational","106 or EventID=140"),
        ("Defender","Microsoft-Windows-Windows Defender/Operational","1116 or EventID=5001"),
        ("Security","Security","4624 or EventID=4625 or EventID=4732 or EventID=4698 or EventID=4702"),
        ("Sysmon","Microsoft-Windows-Sysmon/Operational","1 or EventID=3")
    ];

    internal static string Digest(string text)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    static string? InstanceDigest(int pid,XElement process)
    {
        var times=process.Elements(process.Name.Namespace+"CreationTime").ToArray();
        if(times.Length!=1 || times[0].HasElements)return null;
        string stamp=times[0].Value;
        // Require an explicit zone. Never infer the local offset or round away ticks.
        bool utc=stamp.EndsWith('Z');
        int body=stamp.Length-(utc?1:6);
        if(body!=19 && (body<21 || body>27 || stamp[19]!='.'))return null;
        string format="yyyy-MM-dd'T'HH:mm:ss"+(body==19?"":"."+new string('f',body-20))+(utc?"'Z'":"zzz");
        if(!DateTimeOffset.TryParseExact(stamp,format,CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,
            out var created) || created<=DateTimeOffset.FromFileTime(0))return null;
        return Digest(FormattableString.Invariant($"{pid}|{created.UtcTicks}"));
    }

    internal static Observation Health(string channel,string provider,int id,int level,long record,DateTimeOffset at)
    {
        var (category,urgent)=(provider.ToLowerInvariant(),id) switch {
            ("disk",7 or 51 or 153 or 157)=>("Storage error",true),
            ("ntfs" or "microsoft-windows-ntfs",55 or 98 or 140)=>("File system error",true),
            ("microsoft-windows-whea-logger",_)=>("Hardware error",level<=2),
            ("microsoft-windows-kernel-power",41) or ("eventlog",6008)=>("Unexpected shutdown",true),
            ("microsoft-windows-wer-systemerrorreporting",1001)=>("System crash",true),
            ("microsoft-windows-resource-exhaustion-detector",2004)=>("Low virtual memory",true),
            ("service control manager",7000 or 7001 or 7009 or 7011 or 7023 or 7024 or 7031 or 7034)=>("Service failure",false),
            ("application error",1000) or ("application hang",1002) or (".net runtime",1026)=>("Application crash or hang",false),
            ("microsoft-windows-windowsupdateclient",20)=>("Windows update failure",false),
            _=>(channel+" error "+id,false)
        };
        string severity=level==1?"Critical":level==2?"Error":"Warning";
        return new(Signal.Health,at,category,$"{channel} log · {severity} · Event {id} · Record {record}",
            Digest($"{channel}|{record}|{at.UtcTicks}"),urgent || level==1);
    }
    // Read subject fields only from the provider's EventData or UserData schema.
    // System/Execution identifies the writer, which may be a reporting host.
    internal static EventIdentity? Identity(string xml)
    {
        if(xml.Length>65536)return null;
        XElement root;
        try {root=XElement.Parse(xml);}
        catch(System.Xml.XmlException){return null;}
        var ns=root.Name.Namespace;
        if(root.Name!=ns+"Event" || root.Element(ns+"System") is not XElement system ||
            system.Element(ns+"Provider")?.Attribute("Name")?.Value is not string provider ||
            !int.TryParse(system.Element(ns+"EventID")?.Value,out int id))return null;
        var fields=root.Element(ns+"EventData")?.Elements(ns+"Data").ToArray() ?? [];
        bool positional=fields.All(x=>x.Attribute("Name")==null);
        // The requested report value says nothing about actual protection.
        // The third property in Event Viewer is an opaque Binary element.
        if(provider=="SecurityCenter" && id==16 && system.Element(ns+"Channel")?.Value=="Application" &&
            positional && fields.Length==2 && fields.All(x=>!x.HasElements) && fields[0].Value=="Windows Defender"){
            string? state=fields[1].Value switch {
                "SECURITY_PRODUCT_STATE_ON"=>"ON",
                "SECURITY_PRODUCT_STATE_OFF"=>"OFF",
                _=>null
            };
            if(state!=null){
                string summary=$"Failed to report Windows Defender status as {state}";
                return new EventIdentity(summary,$"Provider   {provider}\n{summary}. Actual protection status is unknown from this event alone.",provider){
                    SecurityReport=state=="ON"?"defender_report_on_failed":"defender_report_off_failed"
                };
            }
        }
        string Get(string key,int index=-1)
        {
            var field=positional && index>=0 ? fields.ElementAtOrDefault(index) :
                fields.FirstOrDefault(x=>string.Equals((string?)x.Attribute("Name"),key,StringComparison.OrdinalIgnoreCase));
            return field is {HasElements:false}?field.Value:"";
        }
        int Pid(int index=-1,bool hex=false)
        {
            string value=Get("ProcessId",index).Trim();
            if(value.StartsWith("0x",StringComparison.OrdinalIgnoreCase)){value=value[2..];hex=true;}
            return int.TryParse(value,hex?NumberStyles.AllowHexSpecifier:NumberStyles.None,
                CultureInfo.InvariantCulture,out int pid) && pid>0?pid:0;
        }
        switch(provider.ToLowerInvariant(),id){
            case ("microsoft-windows-resource-exhaustion-detector",2004):
                XNamespace memory="http://www.microsoft.com/Windows/Resource/Exhaustion/Detector/Events";
                var processes=root.Element(ns+"UserData")?.Element(memory+"MemoryExhaustionInfo")?.Element(memory+"ProcessInfo");
                long largest=0;
                XElement? selected=null;
                int selectedPid=0;
                foreach(var process in processes?.Elements()??[]){
                    if(process.Name.Namespace!=memory || !process.Name.LocalName.StartsWith("Process_",StringComparison.Ordinal) ||
                        !int.TryParse(process.Name.LocalName.AsSpan(8),NumberStyles.None,CultureInfo.InvariantCulture,out _) ||
                        !long.TryParse(process.Element(memory+"CommitCharge")?.Value,NumberStyles.None,CultureInfo.InvariantCulture,out long bytes) || bytes<=largest ||
                        !int.TryParse(process.Element(memory+"ID")?.Value,NumberStyles.None,CultureInfo.InvariantCulture,out int processId) || processId<=0)continue;
                    largest=bytes;
                    selected=process;
                    selectedPid=processId;
                }
                if(selected==null)return EventIdentity.Create(provider);
                var consumer=EventIdentity.Create(provider,name:selected.Element(memory+"Name")?.Value,pid:selectedPid);
                return consumer==null?EventIdentity.Create(provider):consumer with {
                    ProcessInstance=InstanceDigest(selectedPid,selected),
                    Description=consumer.Description+FormattableString.Invariant($"\nLargest recorded commit   {largest/1073741824.0:F2} GiB")
                };
            case ("microsoft-windows-security-auditing",4624 or 4625):
                var requester=EventIdentity.Create(provider,image:Get("ProcessName"),pid:Pid());
                return requester?.Summary.Length>0?requester with {Summary="Local requester · "+requester.Summary}:requester;
            case ("microsoft-windows-windows defender",1116):
                return EventIdentity.Create(provider,image:Get("Process Name"));
            case ("service control manager",7000 or 7001 or 7009 or 7011 or 7023 or 7024 or 7031 or 7034):
                bool timeout=id is 7009 or 7011;
                string service=Get("ServiceName");
                if(service=="")service=timeout?Get("param2",1):Get("param1",0);
                return EventIdentity.Create(provider,service);
            case ("service control manager",7045):
                var registration=ServiceRegistration.Parse(Get("ServiceName"),Get("ImagePath"));
                return EventIdentity.Create(provider,Get("ServiceName"),image:registration.Executable);
            case ("application error",1000):
                return EventIdentity.Create(provider,name:Get("AppName",0),image:Get("AppPath",10),pid:Pid(8));
            case ("application hang",1002):
                return EventIdentity.Create(provider,name:Get("AppName",0),image:Get("ExeFileName",5),pid:Pid(2,true));
            case (".net runtime",1026):
                // The classic payload is a multiline message. Only recognize
                // the explicit application header, never paths in stack traces.
                string message=Get("AppName",0);
                if(positional){
                    const string prefix="Application: ";
                    int end=message.IndexOfAny(['\r','\n']);
                    message=message.StartsWith(prefix,StringComparison.Ordinal) ?
                        message[prefix.Length..(end<0?message.Length:end)]:"";
                }
                return EventIdentity.Create(provider,name:message);
            case ("microsoft-windows-sysmon",1 or 3):
                return EventIdentity.Create(provider,image:Get("Image"),pid:Pid());
            default:return EventIdentity.Create(provider);
        }
    }

    internal static Dictionary<string,string> Fields(string xml)
    {
        var fields=new Dictionary<string,string>();
        foreach(var e in XElement.Parse(xml).Descendants().Where(x=>x.Name.LocalName=="Data"))
            if(e.Attribute("Name")?.Value is string name && name is "TargetSid" or "LogonType" or "IpAddress"
                or "ProcessGuid" or "ProcessId" or "TerminalSessionId" or "Image" or "OriginalFileName" or "Initiated"
                or "ServiceName" or "ImagePath")
                fields[name]=e.Value;
        return fields;
    }

    internal static Observation? Map(string feed,int id,DateTimeOffset at,Dictionary<string,string> data)
    {
        string Get(string key)=>data.GetValueOrDefault(key,"");
        Observation Change(string name,string detail,bool high=false)=>new(Signal.Change,at,name,detail,"",high);
        switch(feed,id){
            case ("Security",4624) when Get("LogonType")=="10":
            case ("Security",4625) when Get("LogonType")=="10":
                string origin=Get("IpAddress");
                string key=origin is "" or "-" ? "" : Digest(origin);
                if(id==4624)return new(Signal.SignIn,at,"Remote interactive sign-in","Windows recorded a successful remote interactive logon.",key,true);
                return key=="" ? null : new(Signal.Failure,at,"Remote sign-ins failed","At least five failures from one source within two minutes.",key);
            case ("Security",4732) when Get("TargetSid")=="S-1-5-32-544":
                return Change("Local administrator added","Windows recorded a new member of the Administrators group.",true);
            case ("Security",4698):case ("Tasks",106):
                return Change("Scheduled task registered","Check newly registered tasks in Task Scheduler.");
            case ("Security",4702):case ("Tasks",140):
                return Change("Scheduled task updated","A scheduled task definition changed.");
            case ("Services",7045):
                return Change("New Windows service","The Service Control Manager reported a new registration (System event 7045).")
                    with { Services=[ServiceRegistration.Parse(Get("ServiceName"),Get("ImagePath"))] };
            case ("Defender",1116):
                return Change("Defender detected a threat","Review protection history for the action taken.",true);
            case ("Defender",5001):
                return Change("Defender real-time protection disabled","Check whether another antivirus provider is active.",true);
            default:return null;
        }
    }
}

// Join only by a Sysmon process GUID with a launch record for this session.
// Connections can arrive first. No destination or command line leaves the reader.
sealed class ConnectionJoin(int session)
{
    readonly Dictionary<Guid,(DateTimeOffset Time,string? Key)> starts=new();
    readonly Dictionary<Guid,DateTimeOffset> pending=new();

    internal Observation? Link(int id,DateTimeOffset at,Dictionary<string,string> d,
        Func<int,DateTimeOffset,string?,string?> identify)
    {
        if(!Guid.TryParse(d.GetValueOrDefault("ProcessGuid"),out var guid) || guid==Guid.Empty)return null;
        if(starts.Count>=512)starts.Remove(starts.Keys.First());
        if(pending.Count>=512)pending.Remove(pending.Keys.First());
        if(id==1){
            if(d.GetValueOrDefault("TerminalSessionId")!=session.ToString(CultureInfo.InvariantCulture) ||
                !int.TryParse(d.GetValueOrDefault("ProcessId"),out int pid))return null;
            string? product=AppIdentity.Match(d.GetValueOrDefault("OriginalFileName")) ??
                AppIdentity.Match(Path.GetFileName(d.GetValueOrDefault("Image")));
            starts[guid]=(at,identify(pid,at,product));
            if(!pending.Remove(guid,out at))return null;
        } else if(id!=3 || !string.Equals(d.GetValueOrDefault("Initiated"),"true",StringComparison.OrdinalIgnoreCase))return null;
        if(!starts.TryGetValue(guid,out var launch)){pending[guid]=at;return null;}
        if(launch.Key==null || at<launch.Time || at-launch.Time>TimeSpan.FromMinutes(2))return null;
        return new(Signal.Outbound,at,"","Sysmon linked an outbound connection to this process. Remote control is unconfirmed.",launch.Key,true);
    }
}
