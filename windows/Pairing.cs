using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Perimeter;

sealed class Pairing : Window
{
    public Settings? Result;
    public bool Forget;

    public Pairing(Dashboard owner, Settings? old)
    {
        Owner = owner;
        Title = "Router connection";
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Width = 490;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        FontSize = 14;
        owner.StyleDialog(this);
        var panel = new StackPanel { Margin=new Thickness(24) };
        Content = panel;
        void Label(string s) => panel.Children.Add(new TextBlock { Text=s, Margin=new Thickness(0,14,0,5),
            TextWrapping=TextWrapping.Wrap });
        var address = new TextBox {Text=old?.Address ?? "",Padding=new Thickness(6)};
        var pin = new TextBox {Text=old?.Fingerprint ?? "",Padding=new Thickness(6),TextWrapping=TextWrapping.Wrap};
        var password = new PasswordBox {Padding=new Thickness(6)};
        var username = new TextBox {Text=old?.Username??"perimeter-report",Padding=new Thickness(6)};
        panel.Children.Add(new TextBlock {Text="Read-only reporting",FontSize=22,FontWeight=FontWeights.SemiBold,
            Foreground=owner.Foreground});
        Label("Use a separate read-only account for each PC. Verify the HTTPS fingerprint independently. Never enter an admin password.");
        Label("Router IPv4 address (check Default Gateway in ipconfig)");
        panel.Children.Add(address);
        Label("SHA-256 certificate fingerprint");
        panel.Children.Add(pin);
        Label("Reporter username for this PC (e.g. perimeter-report-pc1)");
        panel.Children.Add(username);
        Label("Reporter password");
        panel.Children.Add(password);
        Label("Settings and seven days of observations are protected by Windows for this user. Re-pairing clears the previous history.");
        var error=new TextBlock {Foreground=(Brush)owner.FindResource("Danger"),TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,8,0,8)};
        panel.Children.Add(error);
        var buttons = new StackPanel {Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right};
        var cancel = new Button {Content="Cancel",IsCancel=true,Padding=new Thickness(14,6,14,6)};
        var confirm = new Button {Content="Connect",Style=(Style)owner.FindResource("Primary"),IsDefault=true,Padding=new Thickness(14,6,14,6),Margin=new Thickness(8,0,0,0)};
        confirm.Click += (_,_) => {
            try {Result=Router.Validate(address.Text,pin.Text,password.Password,username.Text.Trim());DialogResult=true;}
            catch(PairingException e) { error.Text=e.Message; }
        };
        if (old!=null)
        {
            var remove = new Button { Content="Forget router",Padding=new Thickness(14,6,14,6),Margin=new Thickness(0,0,16,0) };
            remove.Click += (_,_) => {
                if (MessageBox.Show(this,"Delete the saved connection and report history?","Forget router",MessageBoxButton.YesNo)==MessageBoxResult.Yes)
                { Forget=true;DialogResult=true; }
            };
            buttons.Children.Add(remove);
        }
        buttons.Children.Add(cancel);
        buttons.Children.Add(confirm);
        panel.Children.Add(buttons);
    }
}
