using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using SentinelGate.Infrastructure.Data;

#nullable disable

namespace SentinelGate.Infrastructure.Migrations;

[DbContext(typeof(SentinelGateDbContext))]
[Migration("20261221200000_InitialCreate")]
public partial class InitialCreate : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "ApiKeys",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 120, nullable: false),
                KeyPrefix = table.Column<string>(type: "TEXT", maxLength: 24, nullable: false),
                KeyHash = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                Role = table.Column<int>(type: "INTEGER", nullable: false),
                CreatedBy = table.Column<string>(type: "TEXT", maxLength: 120, nullable: false),
                CreatedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                ExpiresAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                RevokedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                LastUsedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_ApiKeys", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "AuditLogs",
            columns: table => new
            {
                Id = table.Column<long>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                TimestampUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                Actor = table.Column<string>(type: "TEXT", maxLength: 120, nullable: false),
                Action = table.Column<string>(type: "TEXT", maxLength: 120, nullable: false),
                Resource = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                Details = table.Column<string>(type: "TEXT", nullable: false),
                PreviousHash = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                EntryHash = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AuditLogs", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Projects",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", maxLength: 160, nullable: false),
                Description = table.Column<string>(type: "TEXT", maxLength: 500, nullable: false),
                TargetType = table.Column<int>(type: "INTEGER", nullable: false),
                TargetLocation = table.Column<string>(type: "TEXT", maxLength: 1024, nullable: false),
                CreatedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                LastScannedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                LatestScore = table.Column<int>(type: "INTEGER", nullable: true),
                LatestGrade = table.Column<string>(type: "TEXT", maxLength: 8, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Projects", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Users",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Username = table.Column<string>(type: "TEXT", maxLength: 80, nullable: false),
                DisplayName = table.Column<string>(type: "TEXT", maxLength: 120, nullable: false),
                Email = table.Column<string>(type: "TEXT", maxLength: 200, nullable: false),
                Role = table.Column<int>(type: "INTEGER", nullable: false),
                PasswordHash = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                PasswordSalt = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                CreatedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                LastLoginAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                IsActive = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Users", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Scans",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                ProjectTargetId = table.Column<Guid>(type: "TEXT", nullable: false),
                Status = table.Column<int>(type: "INTEGER", nullable: false),
                TriggeredBy = table.Column<string>(type: "TEXT", maxLength: 120, nullable: false),
                QueuedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                StartedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                CompletedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                FilesScanned = table.Column<int>(type: "INTEGER", nullable: false),
                RulesEvaluated = table.Column<int>(type: "INTEGER", nullable: false),
                SecurityScore = table.Column<int>(type: "INTEGER", nullable: false),
                SecurityGrade = table.Column<string>(type: "TEXT", maxLength: 8, nullable: false),
                ErrorMessage = table.Column<string>(type: "TEXT", maxLength: 1000, nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Scans", x => x.Id);
                table.ForeignKey(
                    name: "FK_Scans_Projects_ProjectTargetId",
                    column: x => x.ProjectTargetId,
                    principalTable: "Projects",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateTable(
            name: "Findings",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                SecurityScanId = table.Column<Guid>(type: "TEXT", nullable: false),
                RuleId = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                Title = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                Description = table.Column<string>(type: "TEXT", nullable: false),
                Severity = table.Column<int>(type: "INTEGER", nullable: false),
                Category = table.Column<int>(type: "INTEGER", nullable: false),
                Status = table.Column<int>(type: "INTEGER", nullable: false),
                CweId = table.Column<string>(type: "TEXT", maxLength: 32, nullable: true),
                OwaspCategory = table.Column<string>(type: "TEXT", maxLength: 128, nullable: true),
                CveId = table.Column<string>(type: "TEXT", maxLength: 64, nullable: true),
                Location = table.Column<string>(type: "TEXT", maxLength: 1024, nullable: false),
                LineNumber = table.Column<int>(type: "INTEGER", nullable: true),
                RedactedSnippet = table.Column<string>(type: "TEXT", nullable: true),
                Remediation = table.Column<string>(type: "TEXT", nullable: false),
                Fingerprint = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                IsNew = table.Column<bool>(type: "INTEGER", nullable: false),
                TriageNote = table.Column<string>(type: "TEXT", nullable: true),
                TriagedBy = table.Column<string>(type: "TEXT", nullable: true),
                TriagedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                DetectedAtUtc = table.Column<DateTimeOffset>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Findings", x => x.Id);
                table.ForeignKey(
                    name: "FK_Findings_Scans_SecurityScanId",
                    column: x => x.SecurityScanId,
                    principalTable: "Scans",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_ApiKeys_KeyHash",
            table: "ApiKeys",
            column: "KeyHash",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_AuditLogs_TimestampUtc",
            table: "AuditLogs",
            column: "TimestampUtc");

        migrationBuilder.CreateIndex(
            name: "IX_Findings_Fingerprint",
            table: "Findings",
            column: "Fingerprint");

        migrationBuilder.CreateIndex(
            name: "IX_Findings_SecurityScanId_Severity",
            table: "Findings",
            columns: new[] { "SecurityScanId", "Severity" });

        migrationBuilder.CreateIndex(
            name: "IX_Scans_ProjectTargetId",
            table: "Scans",
            column: "ProjectTargetId");

        migrationBuilder.CreateIndex(
            name: "IX_Scans_QueuedAtUtc",
            table: "Scans",
            column: "QueuedAtUtc");

        migrationBuilder.CreateIndex(
            name: "IX_Users_Username",
            table: "Users",
            column: "Username",
            unique: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "ApiKeys");
        migrationBuilder.DropTable(name: "AuditLogs");
        migrationBuilder.DropTable(name: "Findings");
        migrationBuilder.DropTable(name: "Users");
        migrationBuilder.DropTable(name: "Scans");
        migrationBuilder.DropTable(name: "Projects");
    }
}
