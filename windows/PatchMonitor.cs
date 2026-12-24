using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace Perimeter;

record WindowsRelease(Version Build,string Release,string Architecture)
{
    public string Product=>$"Windows {(Build.Build>=22000?11:10)} Version {Release} for {Architecture}-based Systems";
    internal static WindowsRelease Read()
    {
        using var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion") ?? throw new IOException();
        if(key.GetValue("InstallationType") as string!="Client" ||
           key.GetValue("DisplayVersion") is not string release || key.GetValue("UBR") is not int revision ||
           !int.TryParse(key.GetValue("CurrentBuildNumber") as string,out var build) ||
           RuntimeInformation.OSArchitecture!=System.Runtime.InteropServices.Architecture.X64 ||
           (key.GetValue("EditionID") as string) is not ("Professional" or "Core" or "CoreSingleLanguage" or "Education" or "Enterprise"))
            throw new PlatformNotSupportedException();
        return new(new Version(10,0,build,revision),release,"x64");
    }
}
record PatchMatch(string KB,Version Fixed,string[] Cves)
{
    public string Key=>KB+"|"+Fixed+"|"+WindowsEvents.Digest(string.Join(",",Cves));
}
record PatchReport(WindowsRelease OS,List<PatchMatch> Matches,int Missing,string Status);

// Accept only a vendor Known Affected status and matching security remediation
// on the installed build train, with independent Windows Update applicability.
static class PatchMonitor
{
    static readonly HttpClient http=new(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,
        AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate}){
        Timeout=TimeSpan.FromSeconds(45),MaxResponseContentBufferSize=32*1024*1024};
    static IEnumerable<JsonElement> Rows(JsonElement e,string name)=>
        e.TryGetProperty(name,out var v) && v.ValueKind==JsonValueKind.Array?v.EnumerateArray():[];
    static string Field(JsonElement e,string name)=>e.TryGetProperty(name,out var v)?v.ToString():"";
    static bool Includes(JsonElement e,string product)=>Rows(e,"ProductID").Any(v=>v.ToString()==product);

    internal static List<PatchMatch> Match(JsonElement doc,WindowsRelease os,HashSet<string> missing)
    {
        var names=Rows(doc.GetProperty("ProductTree"),"FullProductName")
            .Where(p=>Field(p,"Value")==os.Product).Select(p=>Field(p,"ProductID")).Distinct().ToArray();
        if(names.Length!=1 || names[0]=="")throw new InvalidDataException("Ambiguous or missing product");
        string id=names[0];
        var groups=new Dictionary<(string KB,Version Fixed),SortedSet<string>>();
        var entries=doc.GetProperty("Vulnerability");
        if(entries.GetArrayLength()==0)throw new InvalidDataException();
        foreach(var entry in entries.EnumerateArray()){
            var cve=Field(entry,"CVE");
            if(!Regex.IsMatch(cve,@"\ACVE-[0-9]{4}-[0-9]{4,10}\z"))continue;
            var statuses=Rows(entry,"ProductStatuses").Where(x=>Includes(x,id)).ToArray();
            if(statuses.Length!=1 || Field(statuses[0],"Type")!="3")continue;
            foreach(var fix in Rows(entry,"Remediations")){
                if(!Includes(fix,id) || Field(fix,"Type")!="2" || Field(fix,"SubType")!="Security Update" ||
                   !Version.TryParse(Field(fix,"FixedBuild"),out var target) || target.Revision<0 ||
                   target.Major!=os.Build.Major || target.Minor!=os.Build.Minor || target.Build!=os.Build.Build ||
                   os.Build>=target || !fix.TryGetProperty("Description",out var desc))continue;
                string kb=Field(desc,"Value");
                if(!Regex.IsMatch(kb,@"\A[0-9]{6,9}\z") || !missing.Contains(kb))continue;
                if(!groups.TryGetValue((kb,target),out var ids))groups[(kb,target)]=ids=new(StringComparer.Ordinal);
                ids.Add(cve);
            }
        }
        return groups.Select(g=>new PatchMatch(g.Key.KB,g.Key.Fixed,g.Value.ToArray())).ToList();
    }

    static object Com(string name)=>Activator.CreateInstance(Type.GetTypeFromProgID(name,true)!)!;
    static HashSet<string> Applicable()
    {
        var ids=new HashSet<string>();
        dynamic session=Com("Microsoft.Update.Session");
        dynamic search=session.CreateUpdateSearcher();
        search.Online=true;
        search.IncludePotentiallySupersededUpdates=false;
        search.CanAutomaticallyUpgradeService=false;
        dynamic results=search.Search("IsInstalled=0 and Type='Software' and DeploymentAction='Installation'");
        if((int)results.ResultCode!=2)throw new IOException("Update source incomplete");
        foreach(dynamic update in results.Updates){
            if((bool)update.IsInstalled || (bool)update.IsBeta || (bool)update.RebootRequired)continue;
            foreach(string kb in update.KBArticleIDs)ids.Add(kb);
        }
        if((bool)((dynamic)Com("Microsoft.Update.SystemInfo")).RebootRequired)throw new InvalidOperationException("Restart pending");
        return ids;
    }
    internal static async Task<PatchReport> Check(CancellationToken token)
    {
        var os=WindowsRelease.Read();
        var missing=Applicable();
        token.ThrowIfCancellationRequested();
        var now=DateTime.UtcNow;
        var hits=new List<PatchMatch>();
        int matchedMonths=0;
        for(int i=0;i<2;i++){
            string month=now.AddMonths(-i).ToString("yyyy-MMM",CultureInfo.InvariantCulture);
            try {
                using var request=new HttpRequestMessage(HttpMethod.Get,"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"+month);
                request.Headers.Accept.ParseAdd("application/json");
                using var response=await http.SendAsync(request,token);
                response.EnsureSuccessStatusCode();
                using var doc=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token));
                hits.AddRange(Match(doc.RootElement,os,missing));
                matchedMonths++;
            }catch(Exception) when(!token.IsCancellationRequested){ }
        }
        token.ThrowIfCancellationRequested();
        if(matchedMonths==0 || WindowsRelease.Read()!=os)throw new InvalidDataException();
        var matches=hits.GroupBy(x=>(x.KB,x.Fixed)).Select(g=>new PatchMatch(g.Key.KB,g.Key.Fixed,
            g.SelectMany(x=>x.Cves).Distinct().Order(StringComparer.Ordinal).ToArray())).ToList();
        return new(os,matches,missing.Count,(matchedMonths<2?"Incomplete · ":"")+
            $"{os.Build} · {matchedMonths}/2 catalogs · {matches.Sum(x=>x.Cves.Length)} CVE matches · Windows only");
    }

    internal static Guid? Reconcile(EndpointHistory history,PatchReport report,DateTimeOffset now)
    {
        Guid? alert=null;
        foreach(var old in history.Items.Where(f=>f.PatchKey!=null && !f.Closed)){
            string[] parts=old.PatchKey!.Split('|');
            if(parts.Length!=3 || !Version.TryParse(parts[1],out var target))continue;
            bool fixedBuild=report.OS.Build.Build==target.Build && report.OS.Build>=target;
            if(fixedBuild || (!report.Status.StartsWith("Incomplete") && report.Matches.All(p=>p.Key!=old.PatchKey))){
                old.Closed=true;
                old.Timeline.Add(new(now,fixedBuild?"Installed build reached the listed fix.":"Match no longer current. Remediation unconfirmed."));
            }
        }
        foreach(var patch in report.Matches){
            if(history.Items.Any(x=>x.PatchKey==patch.Key && !x.Closed))continue;
            string detail=$"Installed {report.OS.Build} · fixed in {patch.Fixed} · Windows Update offers KB{patch.KB}.\n"+
                string.Join(", ",patch.Cves);
            var id=history.Apply(new(Signal.Patch,now,$"KB{patch.KB} · {patch.Cves.Length} Windows CVEs",detail,patch.Key,true,
                Raw:$"Product = {report.OS.Product}\nInstalled = {report.OS.Build}\nMSRC FixedBuild = {patch.Fixed}\nWindows Update KBArticleID = {patch.KB}\nIsInstalled = false\n"+string.Join("\n",patch.Cves)),now);
            alert??=id;
        }
        return alert;
    }
}
