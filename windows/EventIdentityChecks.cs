using System;
using System.Text.Json;

namespace Perimeter;

internal static class EventIdentityChecks
{
    internal static void Run()
    {
        static void Check(bool ok,string test)
        {
            if(!ok)throw new InvalidOperationException("Event identity "+test);
        }
        static EventIdentity Parse(string provider,int id,string data)=>
            WindowsEvents.Identity($"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"+
                $"<System><Provider Name='{provider}'/><EventID>{id}</EventID><Execution ProcessID='999'/></System>"+
                $"<EventData>{data}<Data Name='CommandLine'>secret</Data></EventData></Event>")
                ?? throw new InvalidOperationException("Expected event provider");

        const string sample="<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"+
            "<System><Provider Name='SecurityCenter'/><EventID>16</EventID><Channel>Application</Channel></System>"+
            "<EventData><Data>Windows Defender</Data><Data>SECURITY_PRODUCT_STATE_ON</Data><Binary>secret</Binary></EventData></Event>";
        var on=WindowsEvents.Identity(sample) ?? throw new InvalidOperationException("Missing SecurityCenter identity");
        var off=WindowsEvents.Identity(sample.Replace("STATE_ON","STATE_OFF")) ??
            throw new InvalidOperationException("Missing SecurityCenter OFF identity");
        Check(on.SecurityReport=="defender_report_on_failed" && on.Summary=="Failed to report Windows Defender status as ON" &&
            off.SecurityReport=="defender_report_off_failed" && off.Summary=="Failed to report Windows Defender status as OFF",
            "failed status reports");
        foreach(var report in new[]{on,off})
            Check(report.Description.Contains("Actual protection status is unknown") && !report.Description.Contains("secret") &&
                JsonSerializer.Serialize(report)=="{}","opaque insertion and private status");
        Check((on with {SecurityReport="secret"}).SecurityReport==null,"restricted report values");
        foreach(string invalid in new[]{
            sample.Replace("SecurityCenter","SecurityCenterOther"),sample.Replace("SecurityCenter","securitycenter"),
            sample.Replace("Application","System"),sample.Replace(">16<",">17<"),
            sample.Replace("Windows Defender","Windows Defender secret"),sample.Replace("STATE_ON","STATE_UNKNOWN"),
            sample.Replace("STATE_ON","STATE_ON secret"),sample.Replace("<Data>Windows Defender</Data>",""),
            sample.Replace("<Data>Windows Defender","<Data Name='CommandLine'>Windows Defender"),
            sample.Replace("</EventData>","<Data>extra</Data></EventData>")
        }){
            var other=WindowsEvents.Identity(invalid);
            Check(other is {SecurityReport:null,Summary:""} && !other.Description.Contains("secret"),"unrecognized status report");
        }
        Check(WindowsEvents.Health("Application","SecurityCenter",16,2,1,DateTimeOffset.UnixEpoch).Name=="Application error 16",
            "stable SecurityCenter category");

        const string scm="Service Control Manager";
        var failure=Parse(scm,7031,"<Data Name='param1'>Print&#10;Spooler&#x202e;</Data><Data Name='param2'>3</Data>");
        Check(failure.Summary=="Service Print\uFFFDSpooler\uFFFD" && failure.Provider==scm,"service sanitation");
        foreach(int id in new[]{7009,7011}){
            var timeout=Parse(scm,id,"<Data Name='param1'>30000</Data><Data Name='param2'>Agent</Data>");
            Check(timeout.Summary=="Service Agent","timeout parameter");
        }
        var installed=Parse(scm,7045,@"<Data Name='ServiceName'>Agent</Data>
            <Data Name='ImagePath'>&quot;C:\Program Files\Agent.exe&quot; --token secret</Data>");
        Check(installed.Description.Contains("Agent.exe") && !installed.Description.Contains("secret"),"registered image");

        var crash=Parse("Application Error",1000,@"<Data Name='AppPath'>C:\Apps\Test.exe</Data>
            <Data Name='ModuleName'>other.dll</Data><Data Name='ProcessId'>0x2a</Data>");
        Check(crash.Summary=="Test.exe · PID 42" && crash.Description.Contains(@"C:\Apps\Test.exe") &&
            !crash.Description.Contains("secret") && !crash.Description.Contains("999"),"crash subject");
        var hang=Parse("Application Hang",1002,"<Data Name='AppName'>Test.exe</Data><Data Name='ProcessId'>2a</Data>");
        Check(hang.Summary==crash.Summary,"hang");
        var runtime=WindowsEvents.Identity("<Event><System><Provider Name='.NET Runtime'/><EventID>1026</EventID></System>"+
            "<EventData><Data>Application: Test.exe&#10;Exception: secret</Data></EventData></Event>");
        Check(runtime?.Summary=="Test.exe" && !runtime.Description.Contains("secret"),"runtime header");
        var unrelated=Parse("Other",1000,"<Data Name='AppName'>Test.exe</Data><Data Name='ProcessId'>42</Data>");
        Check(unrelated.Summary=="" && unrelated.Description=="Provider   Other","no inferred subject");
        var bad=Parse("Application Error",1000,@"<Data Name='AppPath'>C:\Test.exe secret</Data><Data Name='ProcessId'>-4</Data>");
        Check(bad.Summary=="" && !bad.Description.Contains("secret"),"invalid path and PID");
        var snapshot=EventIdentity.Create(null,image:@"C:\Apps\Test.exe",pid:42);
        Check(snapshot!=null && snapshot.Summary==crash.Summary && snapshot.Provider=="","snapshot");
        Check(JsonSerializer.Serialize(crash)=="{}","private fields");
        const string resource="Microsoft-Windows-Resource-Exhaustion-Detector";
        const string started="2026-12-17T12:00:00.1234567Z";
        EventIdentity Memory(string? creation,string pid="22",bool includeSmall=true)=>WindowsEvents.Identity(
            $"<Event><System><Provider Name='{resource}'/><EventID>2004</EventID></System>"+
            "<UserData><MemoryExhaustionInfo xmlns='http://www.microsoft.com/Windows/Resource/Exhaustion/Detector/Events'><ProcessInfo>"+
            (includeSmall?"<Process_1><Name>small.exe</Name><ID>11</ID><CommitCharge>1024</CommitCharge>"+
                "<CreationTime>2026-12-10T12:00:00Z</CreationTime></Process_1>":"")+
            $"<Process_2><Name>large.exe</Name><ID>{pid}</ID><CommitCharge>5368709120</CommitCharge>"+
            (creation==null?"":$"<CreationTime>{creation}</CreationTime>")+
            "</Process_2></ProcessInfo></MemoryExhaustionInfo></UserData></Event>") ??
            throw new InvalidOperationException("Missing memory event identity");
        var memory=Memory(started);
        Check(memory.Summary=="large.exe · PID 22" && memory.Detail.Contains("5.00 GiB") &&
            WindowsEvents.Health("System",resource,2004,3,12,DateTimeOffset.UnixEpoch).High,"largest recorded commit");
        string instance=memory.ProcessInstance ?? throw new InvalidOperationException("Missing process instance");
        Check(instance.Length==64 && instance==Memory("2026-12-17T07:00:00.1234567-05:00",includeSmall:false).ProcessInstance,
            "selected process and UTC normalization");
        Check(Memory("2026-12-17T12:00:00.1234568Z").ProcessInstance is string reused && reused!=instance &&
            Memory(started,"23").ProcessInstance is string distinct && distinct!=instance,"PID reuse and distinct PIDs");
        foreach(string? invalid in new string?[]{null,"","unknown","2026-12-17T23:13:30","2026-12-17T23:13:30+19:00",
            "2026-02-30T23:13:30Z","1601-01-01T00:00:00Z","2026-12-17T12:00:00.12345678Z"})
            Check(Memory(invalid) is {ProcessInstance:null,Summary:"large.exe · PID 22"},"no timestamp fallback");
        foreach(string invalidPid in new[]{"","0","-1","bad","2147483648"})
            Check(Memory(started,invalidPid,false).ProcessInstance==null,"invalid process ID");
        Check(Memory(started,"0").ProcessInstance is string fallback &&
            fallback==Memory("2026-12-10T12:00:00+00:00","11",false).ProcessInstance,"largest valid process");
        Check(crash.ProcessInstance==null && JsonSerializer.Serialize(memory)=="{}" &&
            memory.Description==Memory(null).Description && !memory.Description.Contains(instance),"private process instance");
        Check(Parse("Microsoft-Windows-Security-Auditing",4624,@"<Data Name='ProcessName'>C:\App.exe</Data><Data Name='ProcessId'>0x21</Data>")
            .Summary=="Local requester · App.exe · PID 33","local sign-in requester");
        Check(Parse("Microsoft-Windows-Windows Defender",1116,@"<Data Name='Process Name'>C:\App.exe</Data>").Summary=="App.exe","Defender process");
        Check(WindowsEvents.Identity("<Event>")==null && EventIdentity.Create(null)==null,"missing identity");

        var pointer=new LogPointer("Application",17,1000,DateTimeOffset.UnixEpoch);
        Check(pointer.Matches("Application",17,1000,pointer.At) &&
            !pointer.Matches("System",17,1000,pointer.At) && !pointer.Matches("Application",18,1000,pointer.At) &&
            !pointer.Matches("Application",17,1002,pointer.At) &&
            !pointer.Matches("Application",17,1000,pointer.At.AddTicks(1)),"exact log pointer");
    }
}
