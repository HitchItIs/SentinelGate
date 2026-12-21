using System.Net;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using SentinelGate.Application;
using SentinelGate.Application.Interfaces;
using SentinelGate.Application.Security;
using SentinelGate.Engines;
using SentinelGate.Infrastructure;
using SentinelGate.Infrastructure.Data;
using SentinelGate.Web.Auth;
using SentinelGate.Web.Components;
using SentinelGate.Web.Endpoints;
using SentinelGate.Web.Hubs;
using SentinelGate.Web.Middleware;

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
});
builder.WebHost.UseStaticWebAssets();

var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? "Data Source=sentinelgate.db";

var runtimeOptions = new SentinelGateRuntimeOptions();
builder.Configuration.GetSection(SentinelGateRuntimeOptions.SectionName).Bind(runtimeOptions);
builder.Services.AddSingleton(runtimeOptions);

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.ForwardLimit = 1; // Trust only the immediate reverse-proxy hop; never clear KnownProxies blindly
    options.RequireHeaderSymmetry = false;

    var trustedProxies = builder.Configuration.GetSection("SentinelGate:TrustedProxies").Get<string[]>() ?? [];
    foreach (var proxyIp in trustedProxies)
    {
        if (IPAddress.TryParse(proxyIp, out var parsed))
        {
            options.KnownProxies.Add(parsed);
        }
    }
});

builder.Services.AddSentinelGateApplication(opts =>
{
    builder.Configuration.GetSection(TargetValidationOptions.SectionName).Bind(opts);
});
builder.Services.AddSentinelGateEngines();
builder.Services.AddSentinelGateInfrastructure(connectionString);

builder.Services.AddSingleton<ScanEventBroadcaster>();
builder.Services.AddSingleton<IScanNotificationService, SignalRScanNotifier>();

builder.Services.AddSignalR();
builder.Services.AddOpenApi();
builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.ReferenceHandler = ReferenceHandler.IgnoreCycles;
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

var keysPath = builder.Configuration["SentinelGate:DataProtectionKeysPath"]
    ?? Path.Combine(builder.Environment.ContentRootPath, "data", "keys");
Directory.CreateDirectory(keysPath);
builder.Services.AddDataProtection()
    .SetApplicationName("SentinelGate")
    .PersistKeysToFileSystem(new DirectoryInfo(keysPath));

builder.Services.AddAuthentication(options =>
    {
        options.DefaultScheme = "DualAuth";
        options.DefaultChallengeScheme = "DualAuth";
    })
    .AddPolicyScheme("DualAuth", "Cookie or Scoped API Key", options =>
    {
        options.ForwardDefaultSelector = context =>
            context.Request.Headers.ContainsKey(ApiKeyAuthenticationHandler.HeaderName)
                ? ApiKeyAuthenticationHandler.SchemeName
                : CookieAuthenticationDefaults.AuthenticationScheme;
    })
    .AddCookie(options =>
    {
        options.LoginPath = "/login";
        options.AccessDeniedPath = "/login?error=forbidden";
        options.Cookie.Name = "SentinelGate.Auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.SlidingExpiration = true;
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
    })
    .AddScheme<AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(
        ApiKeyAuthenticationHandler.SchemeName,
        _ => { });

builder.Services.AddAuthorizationBuilder()
    .AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"))
    .AddPolicy("AnalystOrAdmin", policy => policy.RequireRole("Admin", "Analyst"));

builder.Services.AddCascadingAuthenticationState();
builder.Services.AddHttpContextAccessor();

var app = builder.Build();

await DatabaseInitializer.InitializeAndSeedAsync(app.Services, runtimeOptions);

app.UseForwardedHeaders();
app.UseMiddleware<SecurityHeadersMiddleware>();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}
else
{
    app.MapOpenApi();
}

app.UseStaticFiles();
app.MapStaticAssets();
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();

app.MapSentinelGateApi();
app.MapHub<ScanProgressHub>("/hubs/scans").RequireAuthorization();

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();

public partial class Program;
