using System.IO.Compression;
using System.Text.RegularExpressions;
using SentinelGate.Application.Interfaces;

namespace SentinelGate.Infrastructure.External;

/// <summary>
/// Downloads public GitHub repositories via GitHub's zipball archive endpoint
/// without requiring a local git binary, enforcing size limits and Zip-Slip traversal checks.
/// </summary>
public sealed class GitHubArchiveDownloader(HttpClient httpClient) : IGitHubRepoDownloader
{
    private const long MaxArchiveBytes = 50L * 1024 * 1024; // 50 MB safety cap

    private static readonly Regex RepoPattern = new(
        @"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/tree/([A-Za-z0-9_./-]+))?/?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public async Task<string> DownloadToTempDirectoryAsync(
        string repositoryUrl,
        CancellationToken cancellationToken = default)
    {
        var match = RepoPattern.Match(repositoryUrl.Trim());
        if (!match.Success)
        {
            throw new InvalidOperationException($"Invalid GitHub repository URL: '{repositoryUrl}'.");
        }

        var owner = match.Groups[1].Value;
        var repo = match.Groups[2].Value;
        var branch = match.Groups[3].Success ? match.Groups[3].Value : null;

        var archiveUrl = string.IsNullOrWhiteSpace(branch)
            ? $"https://github.com/{owner}/{repo}/archive/HEAD.zip"
            : $"https://github.com/{owner}/{repo}/archive/refs/heads/{branch}.zip";

        using var request = new HttpRequestMessage(HttpMethod.Get, archiveUrl);
        request.Headers.UserAgent.ParseAdd("SentinelGate-RepoScanner/1.0");

        using var response = await httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(
                $"Could not download GitHub repository '{owner}/{repo}' (HTTP {(int)response.StatusCode}). Ensure the repository is public.");
        }

        if (response.Content.Headers.ContentLength > MaxArchiveBytes)
        {
            throw new InvalidOperationException("Repository archive exceeds the 50 MB scan limit.");
        }

        var tempRoot = Path.Combine(Path.GetTempPath(), $"sentinelgate-gh-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        var zipPath = Path.Combine(tempRoot, "repo.zip");
        var extractDir = Path.Combine(tempRoot, "src");
        Directory.CreateDirectory(extractDir);

        try
        {
            await using (var remoteStream = await response.Content.ReadAsStreamAsync(cancellationToken))
            await using (var fileStream = File.Create(zipPath))
            {
                var buffer = new byte[81920];
                long totalBytes = 0;
                int read;
                while ((read = await remoteStream.ReadAsync(buffer, cancellationToken)) > 0)
                {
                    totalBytes += read;
                    if (totalBytes > MaxArchiveBytes)
                    {
                        throw new InvalidOperationException("Repository archive exceeded the 50 MB download limit.");
                    }

                    await fileStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                }
            }

            ExtractArchiveSafely(zipPath, extractDir);
            File.Delete(zipPath);
            return extractDir;
        }
        catch
        {
            if (Directory.Exists(tempRoot))
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { /* best-effort cleanup */ }
            }

            throw;
        }
    }

    /// <summary>
    /// Extracts a ZIP archive into extractDir while blocking Zip-Slip path traversal entries (e.g. ../../evil).
    /// </summary>
    public static void ExtractArchiveSafely(string zipPath, string extractDir)
    {
        var canonicalRoot = Path.GetFullPath(extractDir);
        if (!canonicalRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            canonicalRoot += Path.DirectorySeparatorChar;
        }

        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.Name))
            {
                continue;
            }

            var destinationPath = Path.GetFullPath(Path.Combine(extractDir, entry.FullName));
            if (!destinationPath.StartsWith(canonicalRoot, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Blocked malicious Zip-Slip archive entry: '{entry.FullName}'.");
            }

            var parentDir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrEmpty(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            entry.ExtractToFile(destinationPath, overwrite: true);
        }
    }
}
