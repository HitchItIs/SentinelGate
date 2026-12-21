using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SentinelGate.Application.Interfaces;
using SentinelGate.Infrastructure.Background;
using SentinelGate.Infrastructure.Data;
using SentinelGate.Infrastructure.External;
using SentinelGate.Infrastructure.Security;
using SentinelGate.Infrastructure.Repositories;

namespace SentinelGate.Infrastructure;

public static class InfrastructureServiceRegistration
{
    public static IServiceCollection AddSentinelGateInfrastructure(
        this IServiceCollection services,
        string sqliteConnectionString,
        bool registerBackgroundWorker = true)
    {
        services.AddDbContext<SentinelGateDbContext>(options =>
            options.UseSqlite(sqliteConnectionString));

        services.AddScoped<IScanRepository, EfScanRepository>();
        services.AddScoped<IAuditLogger, HashChainedAuditLogger>();
        services.AddScoped<IApiKeyService, ApiKeyService>();
        services.AddScoped<IUserAuthenticationService, UserAuthenticationService>();
        services.AddSingleton<IPasswordHasher, PasswordHasherService>();

        services.AddHttpClient<IOsvVulnerabilityClient, OsvApiClient>(client =>
        {
            client.Timeout = TimeSpan.FromSeconds(6);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("SentinelGate/1.0");
        });

        services.AddHttpClient<IGitHubRepoDownloader, GitHubArchiveDownloader>(client =>
        {
            client.Timeout = TimeSpan.FromSeconds(45);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("SentinelGate/1.0");
        });

        services.AddSingleton<IScanJobQueue, ScanJobQueue>();
        if (registerBackgroundWorker)
        {
            services.AddHostedService<ScanBackgroundWorker>();
        }

        return services;
    }
}
