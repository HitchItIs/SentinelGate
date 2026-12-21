using Microsoft.Extensions.DependencyInjection;
using SentinelGate.Application.Interfaces;
using SentinelGate.Engines.Roslyn;
using SentinelGate.Engines.Roslyn.Rules;
using SentinelGate.Engines.Scanners;

namespace SentinelGate.Engines;

public static class EnginesServiceRegistration
{
    public static IServiceCollection AddSentinelGateEngines(this IServiceCollection services)
    {
        // Modular Roslyn SyntaxTree SAST rules (Open/Closed Principle)
        services.AddSingleton<IRoslynSecurityRule, SqlInjectionRule>();
        services.AddSingleton<IRoslynSecurityRule, TlsCertificateBypassRule>();
        services.AddSingleton<IRoslynSecurityRule, WeakCryptographyRule>();
        services.AddSingleton<IRoslynSecurityRule, InsecureRandomRule>();
        services.AddSingleton<IRoslynSecurityRule, CommandInjectionRule>();
        services.AddSingleton<IRoslynSecurityRule, UnsafeDeserializationRule>();
        services.AddSingleton<IRoslynSecurityRule, XxeDtdProcessingRule>();
        services.AddSingleton<IRoslynSecurityRule, PermissiveCorsRule>();
        services.AddSingleton<IRoslynSecurityRule, OpenRedirectRule>();

        // Pluggable security scanning engines
        services.AddScoped<ISecurityScanner, SecretDetectionScanner>();
        services.AddScoped<ISecurityScanner, RoslynCSharpSastScanner>();
        services.AddScoped<ISecurityScanner, DependencyVulnerabilityScanner>();

        services.AddHttpClient<HttpSecurityHeaderScanner>(client =>
        {
            client.Timeout = TimeSpan.FromSeconds(8);
        });
        services.AddScoped<ISecurityScanner>(sp => sp.GetRequiredService<HttpSecurityHeaderScanner>());

        return services;
    }
}
