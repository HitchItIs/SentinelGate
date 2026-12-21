using Microsoft.Extensions.DependencyInjection;
using SentinelGate.Application.Security;
using SentinelGate.Application.Services;

namespace SentinelGate.Application;

public static class ApplicationServiceRegistration
{
    public static IServiceCollection AddSentinelGateApplication(
        this IServiceCollection services,
        Action<TargetValidationOptions>? configureValidation = null)
    {
        var options = new TargetValidationOptions();
        configureValidation?.Invoke(options);

        services.AddSingleton(options);
        services.AddSingleton<IDnsResolver, SystemDnsResolver>();
        services.AddSingleton<ITargetValidationGuard, TargetValidationGuard>();
        services.AddScoped<ScanOrchestrator>();
        return services;
    }
}
