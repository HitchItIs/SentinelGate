// sentinel-ignore-file
using System.Text.RegularExpressions;
using SentinelGate.Application.DTOs;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Enums;

namespace SentinelGate.Engines.Scanners;

/// <summary>
/// High-precision secret and credential leak scanner combining curated provider signatures
/// with Shannon entropy analysis and automatic value redaction.
/// </summary>
public sealed partial class SecretDetectionScanner : ISecurityScanner
{
    public string Name => "Secret & Credential Leak Scanner";

    private static readonly HashSet<string> IgnoredDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", "bin", "obj", "node_modules", ".vs", ".idea", "TestResults", "packages", "dist", "build", ".next"
    };

    private static readonly HashSet<string> ScannableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".json", ".xml", ".config", ".yml", ".yaml", ".env", ".txt", ".ini", ".properties",
        ".js", ".ts", ".tsx", ".jsx", ".py", ".ps1", ".sh", ".dockerfile", ".tf", ".csproj", ".razor", ".sql"
    };

    private sealed record SecretRule(
        string RuleId,
        string Title,
        FindingSeverity Severity,
        Regex Pattern,
        string Remediation);

    private static readonly IReadOnlyList<SecretRule> Rules =
    [
        new(
            "SG-SEC-001",
            "AWS Access Key ID Detected",
            FindingSeverity.Critical,
            new Regex(@"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", RegexOptions.Compiled),
            "Revoke the IAM access key immediately in AWS IAM, rotate credentials, and load secrets via AWS Secrets Manager or environment variables."),
        new(
            "SG-SEC-002",
            "GitHub Personal Access Token Detected",
            FindingSeverity.Critical,
            new Regex(@"\b(gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,})\b", RegexOptions.Compiled),
            "Revoke the exposed token under GitHub Developer Settings -> Personal Access Tokens and use short-lived GitHub Actions OIDC tokens instead."),
        new(
            "SG-SEC-003",
            "Stripe Live Secret Key Detected",
            FindingSeverity.Critical,
            new Regex(@"\b(sk_live_[0-9a-zA-Z]{24,})\b", RegexOptions.Compiled),
            "Roll the Stripe API key immediately from the Stripe Dashboard and store it in your secret vault or user-secrets."),
        new(
            "SG-SEC-004",
            "Private Cryptographic Key Material Committed",
            FindingSeverity.Critical,
            new Regex(@"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", RegexOptions.Compiled),
            "Remove private keys from source control, purge Git history with git-filter-repo, and generate a fresh keypair."),
        new(
            "SG-SEC-005",
            "Database Connection String with Embedded Password",
            FindingSeverity.High,
            new Regex(@"(?:Password|Pwd)\s*=\s*([^;""'\s]{6,})", RegexOptions.Compiled | RegexOptions.IgnoreCase),
            "Use Managed Identity / Integrated Security or inject database credentials at runtime via environment variables or Azure Key Vault."),
        new(
            "SG-SEC-006",
            "Hardcoded JWT Bearer Token",
            FindingSeverity.High,
            new Regex(@"\b(eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,})\b", RegexOptions.Compiled),
            "Never hardcode signed JWTs in code or config files. Issue short-lived tokens dynamically via your identity provider."),
        new(
            "SG-SEC-007",
            "Slack API or Webhook Token Detected",
            FindingSeverity.High,
            new Regex(@"\b(xox[baprs]-[0-9A-Za-z-]{10,48})\b", RegexOptions.Compiled),
            "Regenerate the Slack OAuth token and restrict workspace scopes."),
        new(
            "SG-SEC-008",
            "Azure Storage Account Key Detected",
            FindingSeverity.Critical,
            new Regex(@"AccountKey=([A-Za-z0-9+/=]{40,})", RegexOptions.Compiled),
            "Rotate the Azure Storage account key and switch to Microsoft Entra ID RBAC authentication."),
        new(
            "SG-SEC-009",
            "Google Cloud / Gemini API Key Detected",
            FindingSeverity.High,
            new Regex(@"\b(AIza[0-9A-Za-z\-_]{35})\b", RegexOptions.Compiled),
            "Restrict or rotate the Google Cloud / Gemini API key in Google Cloud Console and load it from environment variables."),
        new(
            "SG-SEC-011",
            "OpenAI API Key Detected",
            FindingSeverity.Critical,
            new Regex(@"\b(sk-(?:proj|svcacct)-[A-Za-z0-9_-]{32,})\b", RegexOptions.Compiled),
            "Revoke the exposed OpenAI API key immediately at platform.openai.com/api-keys and inject it via runtime secrets."),
        new(
            "SG-SEC-012",
            "Anthropic Claude API Key Detected",
            FindingSeverity.Critical,
            new Regex(@"\b(sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{32,})\b", RegexOptions.Compiled),
            "Revoke the Anthropic API key in console.anthropic.com and move it out of source control."),
        new(
            "SG-SEC-013",
            "HuggingFace Access Token Detected",
            FindingSeverity.High,
            new Regex(@"\b(hf_[A-Za-z0-9]{30,})\b", RegexOptions.Compiled),
            "Invalidate the HuggingFace token under Settings -> Access Tokens and rotate credentials."),
        new(
            "SG-SEC-014",
            "SendGrid API Key Detected",
            FindingSeverity.High,
            new Regex(@"\b(SG\.[A-Za-z0-9_-]{20,24}\.[A-Za-z0-9_-]{40,46})\b", RegexOptions.Compiled),
            "Delete the SendGrid API key immediately and issue a least-privilege replacement stored in a secret vault."),
        new(
            "SG-SEC-015",
            "npm Access Token Detected",
            FindingSeverity.High,
            new Regex(@"\b(npm_[A-Za-z0-9]{32,})\b", RegexOptions.Compiled),
            "Revoke the npm granular access token via npmjs.com and switch to OIDC trusted publishing in CI."),
        new(
            "SG-SEC-016",
            "SentinelGate Scoped API Key Committed",
            FindingSeverity.Critical,
            new Regex(@"\b(sg_live_[A-Za-z0-9_-]{32,})\b", RegexOptions.Compiled),
            "Revoke the leaked SentinelGate key under /api-keys immediately and supply it via SENTINELGATE_API_KEY secret.")
    ];

    private static readonly Regex GenericAssignmentRegex = new(
        @"(?i)[A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?secret|secret[_-]?key|signing[_-]?key|master[_-]?password|jwt[_-]?secret|webhook[_-]?secret|private[_-]?key)[""']?\s*[:=]\s*[""']([^""'\s]{16,})[""']",
        RegexOptions.Compiled);

    private static readonly string[] SafePlaceholderIndicators =
    [
        "example", "placeholder", "your_", "change_me", "changeme", "replace_me", "dummy", "xxxxxx", "000000"
    ];

    public bool Supports(TargetType targetType) =>
        targetType is TargetType.LocalDirectory or TargetType.DemoVulnerableLab or TargetType.GitRepository;

    public async Task<ScannerExecutionResult> ScanAsync(
        ScanRequestContext context,
        CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(context.TargetLocation))
        {
            return new ScannerExecutionResult(Name, 0, Rules.Count + 1, []);
        }

        var files = EnumerateScannableFiles(context.TargetLocation).ToList();
        var findings = new List<DetectedFinding>();

        foreach (var file in files)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var fileInfo = new FileInfo(file);
            if (fileInfo.Length > 1_048_576) // Skip files > 1 MB
            {
                continue;
            }

            var lines = await File.ReadAllLinesAsync(file, cancellationToken);
            if (lines.Length > 0 && lines[0].Contains("sentinel-ignore-file", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var relativePath = Path.GetRelativePath(context.TargetLocation, file).Replace('\\', '/');

            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i];
                if (string.IsNullOrWhiteSpace(line) ||
                    line.Contains("sentinel-ignore", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var matchedSpecificRule = false;

                foreach (var rule in Rules)
                {
                    var match = rule.Pattern.Match(line);
                    if (!match.Success)
                    {
                        continue;
                    }

                    var rawSecret = match.Groups.Count > 1 && match.Groups[1].Success
                        ? match.Groups[1].Value
                        : match.Value;

                    if (LooksLikePlaceholder(rawSecret))
                    {
                        continue;
                    }

                    matchedSpecificRule = true;
                    findings.Add(new DetectedFinding(
                        RuleId: rule.RuleId,
                        Title: rule.Title,
                        Description: $"Potential hardcoded secret matched signature '{rule.RuleId}' in '{relativePath}'.",
                        Severity: rule.Severity,
                        Category: ScanCategory.SecretLeak,
                        Location: relativePath,
                        LineNumber: i + 1,
                        RedactedSnippet: RedactLine(line, rawSecret),
                        Remediation: rule.Remediation,
                        CweId: "CWE-798",
                        OwaspCategory: "A02:2021 Cryptographic Failures"));
                }

                if (!matchedSpecificRule)
                {
                    var genericMatch = GenericAssignmentRegex.Match(line);
                    if (genericMatch.Success)
                    {
                        var candidate = genericMatch.Groups[1].Value;
                        var entropy = CalculateShannonEntropy(candidate);
                        if (!LooksLikePlaceholder(candidate) && entropy >= 3.5)
                        {
                            findings.Add(new DetectedFinding(
                                RuleId: "SG-SEC-010",
                                Title: "High-Entropy Hardcoded Secret Assignment",
                                Description: $"High-entropy credential literal detected (Shannon entropy: {entropy:F2} bits/char).",
                                Severity: FindingSeverity.High,
                                Category: ScanCategory.SecretLeak,
                                Location: relativePath,
                                LineNumber: i + 1,
                                RedactedSnippet: RedactLine(line, candidate),
                                Remediation: "Move secrets out of source code into .NET User Secrets, environment variables, or a dedicated secret manager.",
                                CweId: "CWE-798",
                                OwaspCategory: "A02:2021 Cryptographic Failures"));
                        }
                    }
                }
            }
        }

        return new ScannerExecutionResult(Name, files.Count, Rules.Count + 1, findings);
    }

    public static double CalculateShannonEntropy(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return 0;
        }

        var counts = new Dictionary<char, int>();
        foreach (var ch in input)
        {
            counts[ch] = counts.GetValueOrDefault(ch) + 1;
        }

        double entropy = 0;
        double length = input.Length;
        foreach (var count in counts.Values)
        {
            var probability = count / length;
            entropy -= probability * Math.Log2(probability);
        }

        return entropy;
    }

    public static string RedactSecret(string secret)
    {
        if (string.IsNullOrEmpty(secret))
        {
            return "****";
        }

        if (secret.Length <= 8)
        {
            return new string('*', secret.Length);
        }

        return $"{secret[..4]}****{secret[^4..]}";
    }

    private static string RedactLine(string line, string secret)
    {
        var trimmed = line.Trim();
        var redacted = trimmed.Replace(secret, RedactSecret(secret), StringComparison.Ordinal);
        return redacted.Length > 180 ? redacted[..180] + "..." : redacted;
    }

    private static bool LooksLikePlaceholder(string value)
    {
        if (value.StartsWith("${", StringComparison.Ordinal) ||
            value.StartsWith("{{", StringComparison.Ordinal) ||
            value.StartsWith('<'))
        {
            return true;
        }

        return SafePlaceholderIndicators.Any(indicator =>
            value.Contains(indicator, StringComparison.OrdinalIgnoreCase));
    }

    internal static IEnumerable<string> EnumerateScannableFiles(string rootDirectory, string? singleExtension = null)
    {
        var stack = new Stack<string>();
        stack.Push(rootDirectory);

        while (stack.Count > 0)
        {
            var currentDir = stack.Pop();

            IEnumerable<string> subDirs;
            try
            {
                subDirs = Directory.EnumerateDirectories(currentDir);
            }
            catch (UnauthorizedAccessException)
            {
                continue;
            }

            foreach (var dir in subDirs)
            {
                var name = Path.GetFileName(dir);
                if (!IgnoredDirectories.Contains(name))
                {
                    stack.Push(dir);
                }
            }

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(currentDir);
            }
            catch (UnauthorizedAccessException)
            {
                continue;
            }

            foreach (var file in files)
            {
                var ext = Path.GetExtension(file);
                var fileName = Path.GetFileName(file);
                if (singleExtension is not null)
                {
                    if (ext.Equals(singleExtension, StringComparison.OrdinalIgnoreCase))
                    {
                        yield return file;
                    }
                }
                else if (ScannableExtensions.Contains(ext) ||
                         fileName.StartsWith(".env", StringComparison.OrdinalIgnoreCase) ||
                         fileName.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase))
                {
                    yield return file;
                }
            }
        }
    }
}
