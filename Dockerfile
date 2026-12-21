# Multi-stage hardened production Dockerfile for SentinelGate (.NET 10)
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY Directory.Build.props SentinelGate.slnx ./
COPY src/SentinelGate.Domain/SentinelGate.Domain.csproj src/SentinelGate.Domain/
COPY src/SentinelGate.Application/SentinelGate.Application.csproj src/SentinelGate.Application/
COPY src/SentinelGate.Engines/SentinelGate.Engines.csproj src/SentinelGate.Engines/
COPY src/SentinelGate.Infrastructure/SentinelGate.Infrastructure.csproj src/SentinelGate.Infrastructure/
COPY src/SentinelGate.Web/SentinelGate.Web.csproj src/SentinelGate.Web/

RUN dotnet restore src/SentinelGate.Web/SentinelGate.Web.csproj

COPY src/ src/
RUN dotnet publish src/SentinelGate.Web/SentinelGate.Web.csproj \
    -c Release \
    -o /app/publish \
    --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app

RUN mkdir -p /app/data && chown -R $APP_UID:$APP_UID /app/data
USER $APP_UID

COPY --from=build /app/publish .

ENV ASPNETCORE_URLS=http://+:8080
ENV ConnectionStrings__DefaultConnection="Data Source=/app/data/sentinelgate.db"
ENV SentinelGate__DataProtectionKeysPath="/app/data/keys"

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://localhost:8080/health || exit 1

ENTRYPOINT ["dotnet", "SentinelGate.Web.dll"]
