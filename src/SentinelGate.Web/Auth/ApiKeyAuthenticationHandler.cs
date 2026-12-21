using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using SentinelGate.Application.Interfaces;

namespace SentinelGate.Web.Auth;

/// <summary>
/// Authenticates sentinel-cli and CI/CD requests via the X-Api-Key header against SHA-256 hashed scoped keys.
/// </summary>
public sealed class ApiKeyAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IApiKeyService apiKeyService)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "ApiKey";
    public const string HeaderName = "X-Api-Key";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(HeaderName, out var headerValues))
        {
            return AuthenticateResult.NoResult();
        }

        var rawKey = headerValues.ToString().Trim();
        if (string.IsNullOrWhiteSpace(rawKey))
        {
            return AuthenticateResult.Fail("Empty API key header.");
        }

        var record = await apiKeyService.ValidateKeyAsync(rawKey, Context.RequestAborted);
        if (record is null)
        {
            return AuthenticateResult.Fail("Invalid, expired, or revoked API key.");
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, record.Id.ToString()),
            new(ClaimTypes.Name, $"apikey:{record.Name}"),
            new(ClaimTypes.Role, record.Role.ToString()),
            new("auth_method", "api_key"),
            new("api_key_prefix", record.KeyPrefix)
        };

        var identity = new ClaimsIdentity(claims, SchemeName);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, SchemeName);

        return AuthenticateResult.Success(ticket);
    }
}
