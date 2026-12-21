using Microsoft.EntityFrameworkCore;
using SentinelGate.Domain.Entities;

namespace SentinelGate.Infrastructure.Data;

public sealed class SentinelGateDbContext(DbContextOptions<SentinelGateDbContext> options) : DbContext(options)
{
    public DbSet<ProjectTarget> Projects => Set<ProjectTarget>();
    public DbSet<SecurityScan> Scans => Set<SecurityScan>();
    public DbSet<SecurityFinding> Findings => Set<SecurityFinding>();
    public DbSet<AuditLogEntry> AuditLogs => Set<AuditLogEntry>();
    public DbSet<UserAccount> Users => Set<UserAccount>();
    public DbSet<ApiKeyRecord> ApiKeys => Set<ApiKeyRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<ProjectTarget>(entity =>
        {
            entity.HasKey(p => p.Id);
            entity.Property(p => p.Id).ValueGeneratedNever();
            entity.Property(p => p.Name).HasMaxLength(160).IsRequired();
            entity.Property(p => p.Description).HasMaxLength(500);
            entity.Property(p => p.TargetLocation).HasMaxLength(1024).IsRequired();
            entity.Property(p => p.LatestGrade).HasMaxLength(8);
            entity.HasMany(p => p.Scans)
                .WithOne(s => s.ProjectTarget)
                .HasForeignKey(s => s.ProjectTargetId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<SecurityScan>(entity =>
        {
            entity.HasKey(s => s.Id);
            entity.Property(s => s.Id).ValueGeneratedNever();
            entity.Property(s => s.TriggeredBy).HasMaxLength(120).IsRequired();
            entity.Property(s => s.SecurityGrade).HasMaxLength(8).IsRequired();
            entity.Property(s => s.ErrorMessage).HasMaxLength(1000);
            entity.HasIndex(s => s.QueuedAtUtc);
            entity.HasMany(s => s.Findings)
                .WithOne(f => f.SecurityScan)
                .HasForeignKey(f => f.SecurityScanId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<SecurityFinding>(entity =>
        {
            entity.HasKey(f => f.Id);
            entity.Property(f => f.Id).ValueGeneratedNever();
            entity.Property(f => f.RuleId).HasMaxLength(64).IsRequired();
            entity.Property(f => f.Title).HasMaxLength(256).IsRequired();
            entity.Property(f => f.Location).HasMaxLength(1024).IsRequired();
            entity.Property(f => f.Fingerprint).HasMaxLength(64).IsRequired();
            entity.Property(f => f.CweId).HasMaxLength(32);
            entity.Property(f => f.CveId).HasMaxLength(64);
            entity.Property(f => f.OwaspCategory).HasMaxLength(128);
            entity.HasIndex(f => new { f.SecurityScanId, f.Severity });
            entity.HasIndex(f => f.Fingerprint);
        });

        modelBuilder.Entity<AuditLogEntry>(entity =>
        {
            entity.HasKey(a => a.Id);
            entity.Property(a => a.Actor).HasMaxLength(120).IsRequired();
            entity.Property(a => a.Action).HasMaxLength(120).IsRequired();
            entity.Property(a => a.Resource).HasMaxLength(256).IsRequired();
            entity.Property(a => a.PreviousHash).HasMaxLength(64).IsRequired();
            entity.Property(a => a.EntryHash).HasMaxLength(64).IsRequired();
            entity.HasIndex(a => a.TimestampUtc);
        });

        modelBuilder.Entity<UserAccount>(entity =>
        {
            entity.HasKey(u => u.Id);
            entity.Property(u => u.Id).ValueGeneratedNever();
            entity.Property(u => u.Username).HasMaxLength(80).IsRequired();
            entity.Property(u => u.DisplayName).HasMaxLength(120).IsRequired();
            entity.Property(u => u.Email).HasMaxLength(200).IsRequired();
            entity.Property(u => u.PasswordHash).HasMaxLength(256).IsRequired();
            entity.Property(u => u.PasswordSalt).HasMaxLength(128).IsRequired();
            entity.HasIndex(u => u.Username).IsUnique();
        });

        modelBuilder.Entity<ApiKeyRecord>(entity =>
        {
            entity.HasKey(k => k.Id);
            entity.Property(k => k.Id).ValueGeneratedNever();
            entity.Property(k => k.Name).HasMaxLength(120).IsRequired();
            entity.Property(k => k.KeyPrefix).HasMaxLength(24).IsRequired();
            entity.Property(k => k.KeyHash).HasMaxLength(64).IsRequired();
            entity.Property(k => k.CreatedBy).HasMaxLength(120).IsRequired();
            entity.HasIndex(k => k.KeyHash).IsUnique();
        });
    }
}
