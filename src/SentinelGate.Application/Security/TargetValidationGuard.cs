using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Application.Security;

public sealed class TargetValidationOptions
{
    public const string SectionName = "SentinelGate:TargetValidation";

    /// <summary>
    /// When false (Production default), blocks RFC1918 private networks, loopback,
    /// link-local, and cloud metadata IPs (e.g., 169.254.169.254) to prevent SSRF.
    /// </summary>
    public bool AllowPrivateNetworkTargets { get; set; }

    /// <summary>
    /// When true (Production default), restricts LocalDirectory scans to configured AllowedScanRoots.
    /// </summary>
    public bool EnforcePathContainment { get; set; } = true;

    public string[] AllowedScanRoots { get; set; } = [];
}

public sealed record TargetValidationResult(bool IsAllowed, string? Reason = null);

public interface IDnsResolver
{
    Task<IPAddress[]> ResolveHostAddressesAsync(string host, CancellationToken cancellationToken = default);
}

public sealed class SystemDnsResolver : IDnsResolver
{
    public Task<IPAddress[]> ResolveHostAddressesAsync(string host, CancellationToken cancellationToken = default) =>
        Dns.GetHostAddressesAsync(host, cancellationToken);
}

public interface ITargetValidationGuard
{
    Task<TargetValidationResult> ValidateAsync(
        TargetType targetType,
        string targetLocation,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Defends SentinelGate against Server-Side Request Forgery (SSRF) and arbitrary path traversal
/// before any scanner accesses the network or local filesystem.
/// </summary>
public sealed class TargetValidationGuard(
    TargetValidationOptions options,
    IDnsResolver dnsResolver) : ITargetValidationGuard
{
    private static readonly string[] BlockedSystemPrefixes =
    [
        @"C:\Windows",
        @"C:\ProgramData",
        "/etc",
        "/proc",
        "/sys",
        "/root"
    ];

    private static readonly Regex GitHubRepoUrlRegex = new(
        @"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/tree/([A-Za-z0-9_./-]+))?/?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public async Task<TargetValidationResult> ValidateAsync(
        TargetType targetType,
        string targetLocation,
        CancellationToken cancellationToken = default)
    {
        if (targetType == TargetType.DemoVulnerableLab)
        {
            return new TargetValidationResult(true);
        }

        if (string.IsNullOrWhiteSpace(targetLocation))
        {
            return new TargetValidationResult(false, "Target location must not be empty.");
        }

        return targetType switch
        {
            TargetType.HttpEndpoint => await ValidateHttpTargetAsync(targetLocation.Trim(), cancellationToken),
            TargetType.LocalDirectory => ValidateDirectoryTarget(targetLocation.Trim()),
            TargetType.GitRepository => ValidateGitHubRepoUrl(targetLocation.Trim()),
            _ => new TargetValidationResult(false, $"Unsupported target type '{targetType}'.")
        };
    }

    public static TargetValidationResult ValidateGitHubRepoUrl(string url)
    {
        if (!GitHubRepoUrlRegex.IsMatch(url))
        {
            return new TargetValidationResult(
                false,
                "GitHub target must be a valid public repository URL (e.g. https://github.com/owner/repo).");
        }

        return new TargetValidationResult(true);
    }

    private async Task<TargetValidationResult> ValidateHttpTargetAsync(string url, CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return new TargetValidationResult(false, "Only absolute http:// and https:// URLs are permitted.");
        }

        if (options.AllowPrivateNetworkTargets)
        {
            return new TargetValidationResult(true);
        }

        if (uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            uri.Host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase))
        {
            return new TargetValidationResult(false, $"SSRF policy blocked internal hostname '{uri.Host}'.");
        }

        IPAddress[] addresses;
        if (IPAddress.TryParse(uri.Host, out var parsedIp))
        {
            addresses = [parsedIp];
        }
        else
        {
            try
            {
                addresses = await dnsResolver.ResolveHostAddressesAsync(uri.Host, cancellationToken);
            }
            catch (SocketException)
            {
                return new TargetValidationResult(false, $"Unable to resolve target host '{uri.Host}'.");
            }
        }

        if (addresses.Length == 0)
        {
            return new TargetValidationResult(false, $"Target host '{uri.Host}' resolved to zero IP addresses.");
        }

        foreach (var address in addresses)
        {
            if (IsRestrictedIpAddress(address))
            {
                return new TargetValidationResult(
                    false,
                    $"SSRF policy blocked private/loopback/metadata IP address '{address}' for host '{uri.Host}'.");
            }
        }

        return new TargetValidationResult(true);
    }

    private TargetValidationResult ValidateDirectoryTarget(string path)
    {
        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception)
        {
            return new TargetValidationResult(false, "Target directory path is invalid.");
        }

        foreach (var blocked in BlockedSystemPrefixes)
        {
            if (fullPath.StartsWith(blocked, StringComparison.OrdinalIgnoreCase))
            {
                return new TargetValidationResult(false, $"Scanning sensitive system directory '{blocked}' is prohibited.");
            }
        }

        if (!options.EnforcePathContainment || options.AllowedScanRoots.Length == 0)
        {
            return new TargetValidationResult(true);
        }

        var normalizedFull = EnsureTrailingSeparator(fullPath);
        var isInsideAllowedRoot = options.AllowedScanRoots
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(r => EnsureTrailingSeparator(Path.GetFullPath(r)))
            .Any(root => normalizedFull.StartsWith(root, StringComparison.OrdinalIgnoreCase));

        return isInsideAllowedRoot
            ? new TargetValidationResult(true)
            : new TargetValidationResult(false, "Path containment policy rejected directory outside AllowedScanRoots.");
    }

    public static bool IsRestrictedIpAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10 ||                                          // 10.0.0.0/8 (RFC1918)
                   b[0] == 127 ||                                         // 127.0.0.0/8 (Loopback)
                   b[0] == 0 ||                                           // 0.0.0.0/8
                   (b[0] == 169 && b[1] == 254) ||                        // 169.254.0.0/16 (Link-local / Cloud Metadata)
                   (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||           // 172.16.0.0/12 (RFC1918)
                   (b[0] == 192 && b[1] == 168) ||                        // 192.168.0.0/16 (RFC1918)
                   (b[0] == 100 && b[1] >= 64 && b[1] <= 127);            // 100.64.0.0/10 (CGNAT)
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            var b = ip.GetAddressBytes();
            return ip.IsIPv6LinkLocal ||
                   ip.IsIPv6SiteLocal ||
                   ip.IsIPv6Multicast ||
                   (b[0] & 0xFE) == 0xFC;                                 // fc00::/7 (Unique Local)
        }

        return true;
    }

    private static string EnsureTrailingSeparator(string path) =>
        path.EndsWith(Path.DirectorySeparatorChar) ? path : path + Path.DirectorySeparatorChar;
}
