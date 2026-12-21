using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace SentinelGate.Infrastructure.Data;

/// <summary>
/// Enables `dotnet ef migrations add` and `dotnet ef database update` without booting the web host.
/// </summary>
public sealed class SentinelGateDbContextFactory : IDesignTimeDbContextFactory<SentinelGateDbContext>
{
    public SentinelGateDbContext CreateDbContext(string[] args)
    {
        var optionsBuilder = new DbContextOptionsBuilder<SentinelGateDbContext>();
        optionsBuilder.UseSqlite("Data Source=sentinelgate.db");
        return new SentinelGateDbContext(optionsBuilder.Options);
    }
}
