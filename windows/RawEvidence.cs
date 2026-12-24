using System;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Perimeter;

record LogPointer(string Channel,long Record,int Number,DateTimeOffset At)
{
    internal bool Matches(string channel,long? record,int number,DateTimeOffset time)=>
        Channel==channel && Record==record && Number==number && At==time;
    internal EventIdentity? ReadIdentity()
    {
        var xml=Read();
        return xml.StartsWith('<')?WindowsEvents.Identity(xml):null;
    }
    internal ServiceRegistration? ReadService()
    {
        if(Channel!="System" || Number!=7045)return null;
        var xml=Read();
        if(!xml.StartsWith('<'))return null;
        try {
            return WindowsEvents.Map("Services",Number,At,WindowsEvents.Fields(xml))?.Services?[0];
        } catch(System.Xml.XmlException){return null;}
    }
    internal string Read()
    {
        const string missing="Original event unavailable. It may have expired, changed or require additional privileges.";
        if(Record<=0 || !(Channel=="Application" || WindowsEvents.Feeds.Any(f=>f.Channel==Channel)))return missing;
        try {
            var query=new EventLogQuery(Channel,PathType.LogName,$"*[System[EventRecordID={Record}]]");
            using var reader=new EventLogReader(query);
            using var row=reader.ReadEvent();
            if(row?.TimeCreated is not DateTime time || !Matches(row.LogName??"",row.RecordId,row.Id,new DateTimeOffset(time)))return missing;
            if(Channel=="System" && Number==7045 && row.ProviderName!="Service Control Manager")return missing;
            var xml=row.ToXml();
            return xml.Length>65536 ? xml[..65536]+"\n[truncated]" : xml;
        } catch(Exception){return missing;}
    }
}

public partial class Dashboard
{
    void RawClick(object sender,RoutedEventArgs e)
    {
        if(Selected is not Finding item)return;
        if(MessageBox.Show(this,"Original records can include names, addresses, arguments and secrets. Display them on this PC only? Do not share the contents without redacting them.",
            "Sensitive evidence",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        var logs=item.Timeline.Select(x=>x.Log).OfType<LogPointer>().Distinct().Take(8).ToArray();
        var snapshots=item.RawDetails.ToArray();
        var output=new TextBox{IsReadOnly=true,AcceptsReturn=true,FontFamily=(FontFamily)Resources["Terminal"],FontSize=14,
            Background=EvidenceText.Background,Foreground=EvidenceText.Foreground,BorderThickness=new Thickness(0),
            TextWrapping=TextWrapping.Wrap,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,Padding=new Thickness(16),Text="Reading local evidence…"};
        var dialog=new Window{Title="Local evidence · "+item.Title,Owner=this,Width=780,Height=530,
            WindowStartupLocation=WindowStartupLocation.CenterOwner,Content=output};
        StyleDialog(dialog);
        dialog.Loaded+=async (_,_)=>{
            string text=await Task.Run(()=>{
                var buf=new StringBuilder();
                foreach(var log in logs)buf.AppendLine($"{log.Channel} · Event {log.Number} · Record {log.Record}").AppendLine(log.Read()).AppendLine();
                foreach(var raw in snapshots)buf.AppendLine(raw).AppendLine();
                return buf.Length==0?"No original source was retained. Session-only details expire when monitoring stops.":buf.ToString();
            });
            if(dialog.IsVisible)output.Text=text;
        };
        dialog.ShowDialog();
        output.Clear();
    }
}
