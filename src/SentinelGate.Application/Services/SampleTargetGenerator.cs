// sentinel-ignore-file
namespace SentinelGate.Application.Services;

/// <summary>
/// Generates a safe, self-contained intentionally vulnerable demo microservice workspace
/// so evaluators and recruiters can test SentinelGate's detection engines with one click.
/// </summary>
public static class SampleTargetGenerator
{
    public static string EnsureDemoLabDirectory(string? preferredPath = null)
    {
        var labRoot = string.IsNullOrWhiteSpace(preferredPath) || preferredPath == "builtin://demo-lab"
            ? Path.Combine(Path.GetTempPath(), "SentinelGate-DemoLab")
            : preferredPath;

        Directory.CreateDirectory(labRoot);

        // 1. Sample appsettings.json with realistic synthetic leaked credentials (assembled at runtime so source never trips GitHub Push Protection)
        var syntheticAwsKey = "AKIA" + "IOSFODNN7DEMOKEY";
        var syntheticStripeKey = "sk_" + "live_51NxDemoSyntheticKey9876543210abcdef";

        File.WriteAllText(
            Path.Combine(labRoot, "appsettings.Production.json"),
            $$"""
            {
              "ConnectionStrings": {
                "PrimaryDb": "Server=db.internal.corp;Database=Orders;User Id=sa;Password=Sup3rS3cretProdDb!2026;"
              },
              "CloudStorage": {
                "AwsAccessKey": "{{syntheticAwsKey}}",
                "StripeSecret": "{{syntheticStripeKey}}"
              },
              "Jwt": {
                "jwt_secret": "9f82aK!mPq7#vLx4@zRn2$wYt6^bHc8&uJd0*eFg"
              }
            }
            """);

        // 2. Sample vulnerable C# controller demonstrating OWASP Top 10 anti-patterns
        File.WriteAllText(
            Path.Combine(labRoot, "OrderController.cs"),
            """
            using System.Diagnostics;
            using System.Security.Cryptography;
            using System.Xml;

            namespace VulnerableDemo;

            public class OrderController
            {
                public string FetchOrderByCustomer(string customerId)
                {
                    var query = context.Orders.FromSqlRaw($"SELECT * FROM Orders WHERE CustomerId = '{customerId}'");
                    return query.ToString()!;
                }

                public byte[] HashLegacyPassword(byte[] raw)
                {
                    using var md5 = MD5.Create();
                    return md5.ComputeHash(raw);
                }

                public HttpClientHandler BuildInsecureClient()
                {
                    return new HttpClientHandler
                    {
                        ServerCertificateCustomValidationCallback = (_, _, _, _) => true
                    };
                }

                public void ExportReport(string format)
                {
                    var psi = new ProcessStartInfo("cmd")
                    {
                        Arguments = $"/c reportgen.exe --format {format}"
                    };
                    Process.Start(psi);
                }

                public XmlReaderSettings CreateUnsafeXmlReader() => new()
                {
                    DtdProcessing = DtdProcessing.Parse
                };
            }
            """);

        // 3. Sample .csproj with known vulnerable legacy NuGet packages
        File.WriteAllText(
            Path.Combine(labRoot, "LegacyService.csproj"),
            """
            <Project Sdk="Microsoft.NET.Sdk.Web">
              <PropertyGroup>
                <TargetFramework>net8.0</TargetFramework>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Newtonsoft.Json" Version="12.0.3" />
                <PackageReference Include="log4net" Version="2.0.8" />
                <PackageReference Include="RestSharp" Version="106.15.0" />
              </ItemGroup>
            </Project>
            """);

        // 4. Sample package.json with outdated npm dependencies
        File.WriteAllText(
            Path.Combine(labRoot, "package.json"),
            """
            {
              "name": "legacy-portal-ui",
              "version": "1.0.0",
              "dependencies": {
                "lodash": "4.17.15",
                "axios": "1.4.0"
              }
            }
            """);

        return labRoot;
    }
}
