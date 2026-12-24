using System;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace Perimeter;

// The registered image can include arguments and credentials. Never resolve,
// expand or execute it. Keep only the displayable image portion in memory.
sealed record ServiceRegistration(string Name,string Executable)
{
    const string Missing="Unavailable";
    public bool HasDetails=>Name!=Missing && Executable!=Missing;
    public string Description=>$"Service   {Name}\nExecutable   {Executable}";
    public string Fingerprint=>WindowsEvents.Digest(Name+"\0"+Executable);

    public static ServiceRegistration Parse(string name,string image)
    {
        static string Clean(string value,int max)
        {
            value=value.Trim();
            if(value.Length==0)return Missing;
            var text=new string(value.Take(max).Select(c=>char.IsControl(c) ||
                char.GetUnicodeCategory(c)==UnicodeCategory.Format ? '\uFFFD' : c).ToArray());
            return text+(value.Length>max?"…":"");
        }
        image=image.TrimStart();
        string path="";
        if(image.StartsWith('"')){
            int end=image.IndexOf('"',1);
            if(end>1)path=image[1..end];
        } else {
            // Preserve spaces in unquoted registered paths. Do not swallow a
            // second program passed as an argument to an extensionless host.
            var match=Regex.Match(image,@"\A[^""\r\n\t]*?\.(?:exe|sys|com)(?=\s|$)",
                RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
            if(match.Success && !Regex.IsMatch(match.Value,@"\s[-/]|[=]|\s[A-Za-z]:\\|^[^\\/\s]+\s"))
                path=match.Value;
            else if(!image.Any(char.IsWhiteSpace) && !image.Contains('"'))path=image;
        }
        return new(Clean(name,256),Clean(path,2048));
    }
}
