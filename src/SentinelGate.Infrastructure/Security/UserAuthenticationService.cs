using Microsoft.EntityFrameworkCore;
using SentinelGate.Application.Interfaces;
using SentinelGate.Domain.Entities;
using SentinelGate.Infrastructure.Data;

namespace SentinelGate.Infrastructure.Security;

public sealed class UserAuthenticationService(
    SentinelGateDbContext dbContext,
    IPasswordHasher passwordHasher) : IUserAuthenticationService
{
    public async Task<UserAccount?> AuthenticateAsync(
        string username,
        string password,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            return null;
        }

        var normalized = username.Trim().ToLowerInvariant();
        var user = await dbContext.Users
            .FirstOrDefaultAsync(u => u.Username.ToLower() == normalized && u.IsActive, cancellationToken);

        if (user is null || !passwordHasher.VerifyPassword(password, user.PasswordHash, user.PasswordSalt))
        {
            return null;
        }

        user.LastLoginAtUtc = DateTimeOffset.UtcNow;
        await dbContext.SaveChangesAsync(cancellationToken);
        return user;
    }
}
