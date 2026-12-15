using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace ProxyCollector.Services;

public readonly record struct CloudflareWarpIpv6Result(
    bool Connected,
    string Detail,
    string? EgressAddress);

/// <summary>
/// Temporarily enables Cloudflare's free consumer WARP client and proves that
/// the runner can make an IPv6 HTTPS request through it. This is only an
/// egress prerequisite; it never verifies or promotes a proxy profile.
/// </summary>
public static class CloudflareWarpIpv6Egress
{
    private static readonly TimeSpan ConnectCommandTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan EgressProbeTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan EgressStartupWindow = TimeSpan.FromSeconds(45);

    public static bool IsEnabled =>
        string.Equals(
            Environment.GetEnvironmentVariable("FASTNODES_IPV6_WARP_ENABLED"),
            "true",
            StringComparison.OrdinalIgnoreCase);

    public static async Task<CloudflareWarpIpv6Result> ConnectAndVerifyAsync(
        CancellationToken cancellationToken = default)
    {
        CommandResult connect = await RunCommandAsync(
            "sudo",
            new[] { "warp-cli", "--accept-tos", "connect" },
            ConnectCommandTimeout,
            cancellationToken);

        if (!connect.Succeeded)
        {
            return new CloudflareWarpIpv6Result(
                false,
                "warp-cli connect failed: " + connect.Describe(),
                null);
        }

        DateTimeOffset deadline = DateTimeOffset.UtcNow + EgressStartupWindow;
        string lastFailure = "Cloudflare trace did not return a response.";

        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();

            CommandResult trace = await RunCommandAsync(
                "curl",
                new[]
                {
                    "-6", "-fsS",
                    "--connect-timeout", "5",
                    "--max-time", "8",
                    "https://www.cloudflare.com/cdn-cgi/trace"
                },
                EgressProbeTimeout,
                cancellationToken);

            if (trace.Succeeded &&
                TryParseCloudflareTrace(trace.StandardOutput, out string egressAddress))
            {
                return new CloudflareWarpIpv6Result(
                    true,
                    "Cloudflare WARP is on and IPv6 HTTPS egress is confirmed.",
                    egressAddress);
            }

            lastFailure = trace.Succeeded
                ? "Cloudflare trace did not report warp=on with a public IPv6 address."
                : trace.Describe();

            await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
        }

        return new CloudflareWarpIpv6Result(
            false,
            $"No verified IPv6 WARP egress within {EgressStartupWindow.TotalSeconds:0}s. Last probe: {lastFailure}",
            null);
    }

    public static async Task<(bool Succeeded, string Detail)> DisconnectAsync(
        CancellationToken cancellationToken = default)
    {
        CommandResult result = await RunCommandAsync(
            "sudo",
            new[] { "warp-cli", "--accept-tos", "disconnect" },
            TimeSpan.FromSeconds(15),
            cancellationToken);

        return (result.Succeeded, result.Describe());
    }

    public static bool TryParseCloudflareTrace(string trace, out string egressAddress)
    {
        egressAddress = "";
        if (string.IsNullOrWhiteSpace(trace)) return false;

        string? warpState = null;
        string? addressText = null;

        foreach (string line in trace.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            int separator = line.IndexOf('=');
            if (separator <= 0) continue;

            string key = line[..separator].Trim();
            string value = line[(separator + 1)..].Trim().TrimEnd('\r');

            if (key.Equals("warp", StringComparison.OrdinalIgnoreCase))
                warpState = value;
            else if (key.Equals("ip", StringComparison.OrdinalIgnoreCase))
                addressText = value;
        }

        if (!string.Equals(warpState, "on", StringComparison.OrdinalIgnoreCase) ||
            !IPAddress.TryParse(addressText, out IPAddress? address) ||
            address.AddressFamily != AddressFamily.InterNetworkV6 ||
            address.IsIPv4MappedToIPv6 ||
            address.IsIPv6LinkLocal ||
            address.IsIPv6SiteLocal ||
            address.IsIPv6Multicast)
            return false;

        egressAddress = address.ToString();
        return true;
    }

    private static async Task<CommandResult> RunCommandAsync(
        string executable,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = executable,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }
        };

        foreach (string argument in arguments)
            process.StartInfo.ArgumentList.Add(argument);

        try
        {
            if (!process.Start())
                return new CommandResult(-1, "", $"Could not start {executable}.", false);

            Task<string> standardOutput = process.StandardOutput.ReadToEndAsync();
            Task<string> standardError = process.StandardError.ReadToEndAsync();

            using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutSource.CancelAfter(timeout);

            try
            {
                await process.WaitForExitAsync(timeoutSource.Token);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    if (!process.HasExited)
                        process.Kill(entireProcessTree: true);
                }
                catch { }

                try { await process.WaitForExitAsync(CancellationToken.None); }
                catch { }

                if (cancellationToken.IsCancellationRequested)
                    throw;

                string timedOutOutput = standardOutput.IsCompletedSuccessfully ? standardOutput.Result : "";
                string timedOutError = standardError.IsCompletedSuccessfully ? standardError.Result : "";
                return new CommandResult(-1, timedOutOutput, timedOutError, true);
            }

            string output = await standardOutput;
            string error = await standardError;
            return new CommandResult(process.ExitCode, output, error, false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return new CommandResult(
                -1,
                "",
                $"{exception.GetType().Name}: {exception.Message}",
                false);
        }
    }

    private sealed record CommandResult(
        int ExitCode,
        string StandardOutput,
        string StandardError,
        bool TimedOut)
    {
        public bool Succeeded => ExitCode == 0 && !TimedOut;

        public string Describe()
        {
            string detail = string.Join(
                " ",
                new[] { StandardOutput.Trim(), StandardError.Trim() }
                    .Where(value => value.Length > 0));

            if (TimedOut)
                return "command timed out" + (detail.Length > 0 ? ": " + detail : "");
            if (ExitCode != 0)
                return $"exit code {ExitCode}" + (detail.Length > 0 ? ": " + detail : "");
            return detail.Length > 0 ? detail : "success";
        }
    }
}
