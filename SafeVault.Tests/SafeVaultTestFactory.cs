using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SafeVault.Data;

namespace SafeVault.Tests
{
    public class SafeVaultTestFactory : WebApplicationFactory<Program>
    {
        // Un solo "root" compartido explícitamente garantiza que TODOS los
        // DbContext resueltos durante la vida de este factory -sin importar
        // en qué request o scope se creen- apunten al MISMO almacén en
        // memoria. Solo compartir el nombre (string) no es suficiente en
        // todos los casos por el cacheo interno de EF Core; esto era lo que
        // causaba que un usuario registrado en un request "desapareciera"
        // en el siguiente (el login no lo encontraba).
        private readonly InMemoryDatabaseRoot _dbRoot = new();
        private readonly string _dbName = $"SafeVaultTestDb_{Guid.NewGuid()}";

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");

            builder.ConfigureAppConfiguration((_, config) =>
            {
                config.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Jwt:Key"] = "clave-de-pruebas-solo-para-testing-1234567890",
                    ["Jwt:Issuer"] = "SafeVaultAPI",
                    ["Jwt:Audience"] = "SafeVaultClient"
                });
            });

            builder.ConfigureServices(services =>
            {
                services.RemoveAll<DbContextOptions<AppDbContext>>();
                services.AddDbContext<AppDbContext>(options =>
                    options.UseInMemoryDatabase(_dbName, _dbRoot));
            });
        }
    }
}