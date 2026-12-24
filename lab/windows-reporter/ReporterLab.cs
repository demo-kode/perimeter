using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Perimeter;

// Synthetic ubus peer. No sockets, certificate installation, app settings or UI.
internal sealed class ReporterLab : IAsyncDisposable
{
    const string Host = "10.254.254.254"; // Only an HTTP authority. ConnectCallback always returns a pipe.
    readonly Router client;
    readonly Settings account;
    readonly string sid;
    readonly CancellationToken stop;
    Task? server;
    Journal journal = new() { Source = Host };
    readonly List<object> steps = [];

    static void Check(bool ok, string name)
    {
        if (!ok) throw new InvalidDataException(name);
    }

    ReporterLab(int pc, X509Certificate2 certificate, CancellationToken token, bool wrongPin = false)
    {
        stop = token;
        sid = pc.ToString("x32");
        account = new(Host, wrongPin ? new string('0', 64) : certificate.GetCertHashString(HashAlgorithmName.SHA256),
            $"synthetic-{pc}", $"perimeter-report-pc{pc}");
        var handler = new SocketsHttpHandler {
            ConnectCallback = (context, _) => {
                Check(context.DnsEndPoint.Host == Host && context.DnsEndPoint.Port == 443, "unexpected target");
                Check(server == null, "unexpected second connection");
                var pair = MemoryDuplex.Create();
                server = Serve(pair.Server, certificate);
                return ValueTask.FromResult(pair.Client);
            }
        };
        client = new Router(account, handler);
    }

    // Script both sides of each RPC exchange before the client connects.
    void Login(string? session = null, bool denied = false)
    {
        object[] result = denied ? [6] : [0, new { ubus_rpc_session = session ?? sid }];
        steps.Add(new {
            @params = new object[] { new string('0', 32), "session", "login",
                new { username = account.Username, password = account.Password } },
            result
        });
    }

    void Read(Report? value)
    {
        object[] result = value == null ? [6] : [0, new { data = JsonSerializer.Serialize(value) }];
        steps.Add(new {
            @params = new object[] { sid, "file", "read",
                new { path = "/var/run/perimeter-review/public/status.json" } },
            result
        });
    }

    async Task Serve(Stream pipe, X509Certificate2 certificate)
    {
        using var endpoint = pipe;
        var start = new ProcessStartInfo("node") {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true
        };
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "peer.cjs"));
        start.Environment.Remove("NODE_OPTIONS");
        using var peer = Process.Start(start) ?? throw new InvalidOperationException("Cannot launch TLS peer");
        try
        {
            using var key = certificate.GetECDsaPrivateKey()!;
            var setup = JsonSerializer.Serialize(new {
                cert = certificate.ExportCertificatePem(), key = key.ExportPkcs8PrivateKeyPem(), steps
            });
            await peer.StandardInput.WriteLineAsync(setup.AsMemory(), stop);
            await peer.StandardInput.FlushAsync(stop);
            var incoming = peer.StandardOutput.BaseStream.CopyToAsync(pipe, stop);
            var outgoing = pipe.CopyToAsync(peer.StandardInput.BaseStream, stop);
            if (await Task.WhenAny(incoming, outgoing) == incoming && !outgoing.IsCompleted)
                throw new InvalidDataException("TLS peer exited early");
            await outgoing;
            peer.StandardInput.Close();
            await peer.WaitForExitAsync(stop);
            await incoming;
            Check(peer.ExitCode == 0, "TLS peer failed");
        }
        finally
        {
            if (!peer.HasExited) peer.Kill();
        }
    }

    public async ValueTask DisposeAsync()
    {
        client.Dispose();
        if (server != null) await server;
    }

    async Task Expect(Report next, string? title = null, bool warning = false)
    {
        var fetched = await client.Fetch(stop);
        Check(fetched.Sequence == next.Sequence && fetched.DNS == next.DNS &&
            (fetched.Events ?? []).SequenceEqual(next.Events ?? []), "wrong report received");
        var notice = journal.Accept(fetched, DateTimeOffset.UtcNow);
        Check(notice?.Title == title && (notice == null || notice.Warning == warning),
              $"unexpected notice for {account.Username} at sequence {next.Sequence}");
    }

    async Task Revoke()
    {
        try { await client.Fetch(stop); }
        catch (PairingException ex) when (ex.Message.Contains("sign-in denied"))
        {
            var now = DateTimeOffset.UtcNow;
            Check(journal.Failed(ex.Message, now) is { Title: "Router reporting interrupted", Warning: true } &&
                  journal.Failed(ex.Message, now) == null, "interruption deduplication");
            return;
        }
        throw new InvalidDataException("revoked client still reading");
    }

    static async Task RejectCertificate(X509Certificate2 certificate, CancellationToken token, bool wrongPin)
    {
        var lab = new ReporterLab(1, certificate, token, wrongPin);
        await using (lab)
        {
            try { await lab.client.Fetch(token); throw new InvalidDataException("certificate accepted"); }
            catch (PairingException ex) when (ex.Message.Contains("certificate")) { }
        }
        Check(lab.server != null, "TLS peer was never started");
    }

    static async Task<int> Main()
    {
        try
        {
            await Run();
            Console.WriteLine("REPORTER_LAB_OK");
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error);
            return 1;
        }
    }

    static async Task Run()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = timeout.Token;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=Perimeter-Lab", key, HashAlgorithmName.SHA256);
        var now = DateTimeOffset.UtcNow;
        using var cert = csr.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
        using var expired = csr.CreateSelfSigned(now.AddHours(-2), now.AddHours(-1));
        await RejectCertificate(cert, token, wrongPin: true);
        await RejectCertificate(expired, token, wrongPin: false);
        Console.WriteLine("PASS wrong pin and expired certificate rejected before HTTP");

        var baseline = new Report(new(now, "normal", new(0, 0, 0)), null, "disabled", "", null,
            2, "boot", "stream", 1, now, "ok", [], JournalOK: true);
        await using (var bad = new ReporterLab(4, cert, token))
        {
            bad.Login("invalid");
            bad.Login();
            bad.Read(baseline);
            bool rejected = false;
            try { await bad.client.Fetch(token); }
            catch (InvalidDataException) { rejected = true; }
            Check(rejected, "invalid session used");
            await bad.Expect(baseline);
        }
        await using (var denied = new ReporterLab(5, cert, token))
        {
            denied.Login();
            denied.Read(null);
            denied.Login();
            denied.Read(baseline);
            try { await denied.client.Fetch(token); throw new InvalidDataException("ACL denial ignored"); }
            catch (PairingException ex) when (ex.Message.Contains("read-only ACL")) { }
            await denied.Expect(baseline);
        }
        Console.WriteLine("PASS malformed and denied sessions discarded before retry");

        await using var first = new ReporterLab(1, cert, token);
        await using var second = new ReporterLab(2, cert, token);
        await using var third = new ReporterLab(3, cert, token);
        var alert = new Incident("dns-1", 1, now, "policy", "critical");
        var changed = baseline with { Sequence = 2, DNS = "policy", Events = [alert] };
        var recovery = baseline with { Sequence = 4, Events = [alert, new("dns-2", 2, now, "ok", "info")] };
        foreach (var pc in new[] { first, second, third })
        {
            var repeated = changed with { Sequence = 3 };
            pc.Login();
            pc.Read(baseline);
            pc.Read(changed);
            pc.Read(changed);
            pc.Read(repeated);
            if (pc == second)
            {
                pc.Read(null);
                pc.Login(denied: true);
            }
            else
            {
                pc.Read(recovery);
                pc.Read(recovery);
            }

            await pc.Expect(baseline);
            await pc.Expect(changed, "DNS settings changed", true);
            await pc.Expect(changed);
            pc.journal = JsonSerializer.Deserialize<Journal>(JsonSerializer.Serialize(pc.journal))!;
            await pc.Expect(repeated);
            Check(pc.journal.Events.Count == 1, "duplicate alert");
        }
        Console.WriteLine("PASS three TLS clients, one DNS warning each, no repeats after journal reload");
        await second.Revoke();
        foreach (var pc in new[] { first, third })
        {
            await pc.Expect(recovery, "DNS matches baseline");
            await pc.Expect(recovery);
            Check(pc.journal.Events.Count == 2, "recovery isolation");
        }
        Console.WriteLine("PASS one interruption for PC2, one recovery each for PC1 and PC3");
    }
}
