using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json.Serialization;

namespace Perimeter;

// Display only. Never include these fields in observation text, keys or reviews.
sealed record EventIdentity(
    [property:JsonIgnore] string Summary,
    [property:JsonIgnore] string Description,
    [property:JsonIgnore] string Provider)
{
    [JsonIgnore] internal string? ProcessInstance {get;init;}
    readonly string? securityReport;
    [JsonIgnore] internal string? SecurityReport
    {
        get=>securityReport;
        init=>securityReport=value is "defender_report_on_failed" or "defender_report_off_failed"?value:null;
    }

    static string Clean(string? value,int limit)
    {
        value=value?.Trim();
        if(string.IsNullOrEmpty(value) || value=="-" || value.Length>limit)return "";
        return new string(value.Select(c=>char.IsControl(c) || char.GetUnicodeCategory(c) is
            UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
            ? '\uFFFD' : c).ToArray());
    }

    internal static EventIdentity? Create(string? provider,string? service=null,string? name=null,
        string? image=null,int pid=0)
    {
        string source=Clean(provider,256),label=Clean(service,256);
        // Only accept an entire executable path. Never display trailing arguments.
        string path=Clean(image,2048);
        if(path.Length>=2 && path[0]=='"' && path[^1]=='"')path=path[1..^1];
        if(!Executable(path) || !Path.IsPathFullyQualified(path))path="";
        string file=path.Length>0?Path.GetFileName(path):Clean(name,256);
        // Process.ProcessName may lack an extension when the image is unreadable.
        bool processName=provider==null && file.All(c=>char.IsLetterOrDigit(c) || c is '.' or '_' or '-');
        if((!processName && !Executable(file)) || file.Contains('\\') || file.Contains('/') || file.Contains(':'))file="";
        string summary=label.Length>0?"Service "+label:file;
        if(pid>0)summary+=(summary.Length>0?" · ":"")+"PID "+pid.ToString(CultureInfo.InvariantCulture);
        string description=string.Join("\n",new[]{
            source.Length>0?"Provider   "+source:"",
            label.Length>0?"Service   "+label:"",
            file.Length>0?"Executable   "+file:"",
            pid>0?"PID   "+pid.ToString(CultureInfo.InvariantCulture):"",
            path.Length>0?"Image   "+path:""
        }.Where(line=>line.Length>0));
        return description.Length==0?null:new(summary,description,source);
    }

    [JsonIgnore] internal string Group => Summary.Split(" · PID ")[0];
    [JsonIgnore] internal string Detail => string.Join("\n",Description.Split('\n')
        .Where(line=>line.StartsWith("Image   ") || line.StartsWith("Largest recorded commit   ")));

    // Only fixed public product labels may enter the review prompt.
    internal static string PublicComponent(string? key)=>key?.ToLowerInvariant() switch {
        "spooler" or "print spooler" or "spoolsv.exe"=>"Print Spooler",
        "wmi" or "winmgmt" or "windows management instrumentation" or "wmiprvse.exe"=>"WMI",
        "microsoft defender" or "windefend" or "msmpeng.exe"=>"Microsoft Defender",
        "wuauserv" or "windows update" or "wuauclt.exe"=>"Windows Update",
        "bits" or "background intelligent transfer service"=>"BITS",
        "dosvc" or "delivery optimization"=>"Delivery Optimization",
        "windows explorer" or "explorer.exe"=>"Windows Explorer",
        "service host" or "svchost.exe"=>"Service Host",
        "microsoft edge" or "msedge.exe"=>"Microsoft Edge",
        "google chrome" or "chrome.exe"=>"Google Chrome",
        "perimeter" or "perimeter.exe" or "perimeterprocessstarts.exe" or "perimeterprocessstarts"=>"Perimeter",
        _=>""
    };

    static bool Executable(string value)
    {
        if(value.IndexOfAny(['"', '<', '>', '|', '*', '?', '='])>=0 ||
            value.Contains(" -") || value.Contains(" /"))return false;
        int end=value.IndexOf(".exe",StringComparison.OrdinalIgnoreCase);
        return end>0 && end==value.Length-4;
    }
}
