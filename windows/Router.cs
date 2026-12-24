using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Perimeter;

sealed class PairingException(string message) : Exception(message);
sealed class Router : IDisposable
{
    const string EmptySession = "00000000000000000000000000000000";
    const string FileName = "/var/run/perimeter-review/public/status.json";
    readonly HttpClient http;
    readonly Settings settings;
    string? session;
    bool pinFailed;

    internal static Settings Validate(string address, string fingerprint, string password,string username="perimeter-report")
    {
        if (!IPAddress.TryParse(address.Trim(), out var ip) || ip.ToString() != address.Trim() ||
            ip.GetAddressBytes() is not ([10, _, _, _] or [172, >=16 and <=31, _, _] or [192, 168, _, _]))
            throw new PairingException("Enter the router’s private IPv4 address.");
        string pin = fingerprint.Replace(":", "").Replace(" ", "").Trim().ToUpperInvariant();
        if (pin.Length != 64 || !pin.All(Uri.IsHexDigit))
            throw new PairingException("Enter the complete SHA-256 certificate fingerprint.");
        if (string.IsNullOrWhiteSpace(password))
            throw new PairingException("Enter the dedicated reporter password.");
        if(username==null || !System.Text.RegularExpressions.Regex.IsMatch(username,@"\Aperimeter-report(?:-[a-z0-9]{1,12})?\z"))
            throw new PairingException("Use perimeter-report or a dedicated name such as perimeter-report-pc1.");
        return new(ip.ToString(),pin,password,username);
    }

    internal static bool Matches(X509Certificate2? certificate, string pin) =>
        certificate != null && certificate.NotBefore <= DateTime.Now && DateTime.Now <= certificate.NotAfter &&
        certificate.GetCertHashString(HashAlgorithmName.SHA256) == pin;

    public Router(Settings config, HttpMessageHandler? testHandler = null)
    {
        settings = Validate(config.Address,config.Fingerprint,config.Password,config.Username);
        var handler = testHandler ?? new SocketsHttpHandler();
        // The offline lab supplies only a stream factory. Apply the same TLS policy there.
        if (handler is SocketsHttpHandler transport)
        {
            transport.AllowAutoRedirect = false;
            transport.UseProxy = false;
            transport.UseCookies = false;
            transport.SslOptions.RemoteCertificateValidationCallback = (_,cert,_,_) => {
                pinFailed = !Matches(cert as X509Certificate2,settings.Fingerprint);
                return !pinFailed;
            };
        }
        http = new(handler) {
            BaseAddress = new Uri($"https://{settings.Address}/ubus"),
            MaxResponseContentBufferSize = 65536,
            Timeout = TimeSpan.FromSeconds(6)
        };
    }

    async Task<(int Code, JsonElement Body)> Call(string sid,string service,string action,object args,CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, http.BaseAddress);
        request.Content = new StringContent(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 1, method = "call",
            @params = new object[] { sid, service, action, args } }), Encoding.UTF8, "application/json");
        using var response = await http.SendAsync(request,ct);
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) return (6,default);
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
        if (doc.RootElement.TryGetProperty("error",out var error) &&
            error.GetProperty("code").GetInt32() is -32001 or -32002) return (6,default);
        var result = doc.RootElement.GetProperty("result");
        int status = result[0].GetInt32();
        return (status,status == 0 ? result[1].Clone() : default);
    }

    public async Task<Report> Fetch(CancellationToken ct)
    {
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                bool reuse = session != null;
                if (!reuse)
                {
                    var login = await Call(EmptySession,"session","login",
                        new { username = settings.Username, password = settings.Password },ct);
                    if (login.Code != 0) throw new PairingException("Reporter sign-in denied. Check the dedicated account.");
                    var candidate = login.Body.GetProperty("ubus_rpc_session").GetString();
                    if (candidate?.Length != 32 || !candidate.All(Uri.IsHexDigit) || candidate == EmptySession)
                        throw new InvalidDataException();
                    session = candidate;
                }
                var result = await Call(session!,"file","read",new { path = FileName },ct);
                if (result.Code == 6)
                {
                    session = null;
                    if (reuse) continue;
                    throw new PairingException("Reporter cannot read status. Check the read-only ACL.");
                }
                if (result.Code != 0) throw new InvalidDataException();
                return Report.Parse(result.Body.GetProperty("data").GetString() ?? "",DateTimeOffset.UtcNow);
            }
            throw new InvalidDataException();
        }
        catch (HttpRequestException) when (pinFailed)
        {
            throw new PairingException("Router certificate changed or expired. Verify it independently.");
        }
    }
    public void Dispose() => http.Dispose();
}
