using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;

namespace Perimeter;

static class AppIdentity
{
    internal const int RulesVersion=1;
    static readonly (string Family,string[] Names)[] Rules=[
        ("ScreenConnect",["screenconnect","screenconnect.client","screenconnect.clientservice","connectwisecontrol","connectwisecontrol.client"]),
        ("AnyDesk",["anydesk"]), ("TeamViewer",["teamviewer","teamviewer_service","teamviewerqs","teamviewer_desktop"]),
        ("Quick Assist",["quickassist","microsoft.quickassist"]), ("RustDesk",["rustdesk"]),
        ("Splashtop",["splashtop","srserver","srsos"]), ("UltraViewer",["ultraviewer","ultraviewer_desktop"]),
        ("Chrome Remote Desktop",["remoting_host","chromeremotedesktop"]),
        ("RemotePC",["remotepc","remotepchost"]), ("LogMeIn",["logmein","logmeinsystray","logmeinsupport"]),
        ("GoToAssist",["gotoassist","g2ax_comm_expert","g2ax_user_high","gotoassistremotesupport"])
    ];
    internal static string? PublicFamily(string title)=>Rules.FirstOrDefault(rule=>rule.Family==title).Family;
    internal static string? Match(string? text)
    {
        if(string.IsNullOrWhiteSpace(text))return null;
        string token=text.Replace(" ","").ToLowerInvariant();
        if(token.EndsWith(".exe",StringComparison.Ordinal))token=token[..^4];
        foreach(var (family,names) in Rules)
            if(names.Any(n=>token==n || token.StartsWith(n+"-",StringComparison.Ordinal) ||
                token.StartsWith(n+"(",StringComparison.Ordinal)))return family;
        return null;
    }
    internal static string Location(string? path)
    {
        if(path==null)return "Location unavailable";
        if(path.Contains(@"\Downloads\",StringComparison.OrdinalIgnoreCase))return "Downloads";
        if(path.Contains(@"\Temp\",StringComparison.OrdinalIgnoreCase))return "Temporary folder";
        if(path.Contains(@"\Program Files",StringComparison.OrdinalIgnoreCase))return "Program files";
        return "Other location";
    }
    internal static bool Local(string path)
    {
        if(path.Length<4 || path[1]!=':' || path[2]!='\\' || !char.IsAsciiLetter(path[0]))return false;
        if(new DriveInfo(path[..3]).DriveType!=DriveType.Fixed)return false;
        for(string? p=path;p!=null;p=Path.GetDirectoryName(p))
            if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)return false;
        return true;
    }
    internal static string? Metadata(string path)
    {
        var info=FileVersionInfo.GetVersionInfo(path);
        return Match(info.OriginalFilename) ?? Match(info.ProductName) ?? Match(info.FileDescription);
    }

    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct TrustFile
    {
        public uint Size;
        public IntPtr Path,Handle,Subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct TrustData
    {
        public uint Size;
        public IntPtr Policy,Client;
        public uint Ui,Revocation,Choice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr State,Url;
        public uint Flags,Context;
        public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll",ExactSpelling=true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    static extern int WinVerifyTrust(IntPtr hwnd,ref Guid action,ref TrustData data);

    // No UI, no retrieval of certificates over the network. Trust is evidence
    // about the file on disk, never an assertion that the owner agreed to access.
    internal static bool Trusted(string path)
    {
        var policy=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        var file=new TrustFile { Size=(uint)Marshal.SizeOf<TrustFile>(), Path=Marshal.StringToCoTaskMemUni(path) };
        IntPtr address=IntPtr.Zero;
        try {
            address=Marshal.AllocHGlobal((int)file.Size);
            Marshal.StructureToPtr(file,address,false);
            var data=new TrustData{Size=(uint)Marshal.SizeOf<TrustData>(),Ui=2,Choice=1,File=address,Flags=0x1000};
            return WinVerifyTrust(new IntPtr(-1),ref policy,ref data)==0;
        } finally {
            Marshal.FreeHGlobal(address);
            Marshal.FreeCoTaskMem(file.Path);
        }
    }
}
