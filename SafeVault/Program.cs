using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Serilog;
using SafeVault.Data;
using SafeVault.Services;

var builder = WebApplication.CreateBuilder(args);

// ---- Serilog: logging estructurado de eventos de seguridad ----
// Va a consola en dev; en prod se puede apuntar a un sink como
// Seq, Application Insights, o un archivo con rotación diaria.
Log.Logger = new LoggerConfiguration()
    .MinimumLevel.Information()
    .WriteTo.Console()
    .WriteTo.File("logs/safevault-.log", rollingInterval: RollingInterval.Day)
    .CreateLogger();
builder.Host.UseSerilog();

// ---- Base de datos ----
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

// ---- Servicios propios ----
builder.Services.AddScoped<UserRepository>();
builder.Services.AddScoped<InputValidationService>();
builder.Services.AddScoped<PasswordService>();
builder.Services.AddScoped<JwtService>();

// ---- Autenticación JWT ----
// IMPORTANTE: la key NO se lee aquí en una variable capturada. Si se lee
// en este punto (código síncrono de arranque), queda "congelada" con lo
// que había en appsettings.json en ese instante exacto -> en pruebas de
// integración con WebApplicationFactory, la configuración de test que
// sobreescribe Jwt:Key se termina de fusionar DESPUÉS de este punto, y el
// closure ya habría capturado el valor viejo (vacío). Por eso se usa
// AddOptions<JwtBearerOptions>().Configure<IConfiguration>(...), que se
// resuelve de forma perezosa vía DI la primera vez que se necesita el
// token -> siempre lee la configuración ya completamente fusionada.
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ClockSkew = TimeSpan.FromSeconds(30) // margen pequeño, no los 5 min por defecto
    };
});

builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<IConfiguration>((options, config) =>
    {
        string key = config["Jwt:Key"]
            ?? throw new InvalidOperationException("Falta configurar Jwt:Key. Ver README.md.");

        if (key.Length < 32)
            throw new InvalidOperationException("Jwt:Key debe tener al menos 32 caracteres.");

        options.TokenValidationParameters.ValidIssuer = config["Jwt:Issuer"];
        options.TokenValidationParameters.ValidAudience = config["Jwt:Audience"];
        options.TokenValidationParameters.IssuerSigningKey =
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key));
    });

builder.Services.AddAuthorization();

// ---- Rate limiting: mitigación de fuerza bruta en login/register ----
// IMPORTANTE: se particiona por IP. Sin esto, AddFixedWindowLimiter crea
// UN SOLO contador global compartido por absolutamente todos los clientes
// que le peguen a "auth" -> un atacante podría bloquear a todos los
// usuarios legítimos con solo 5 requests, sin importar su propia IP.
builder.Services.AddRateLimiter(options =>
{
    options.AddPolicy("auth", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "sin-ip",
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 5,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst
            }));
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
});

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

// Fuerza HTTPS siempre -> un JWT interceptado por HTTP plano
// es tan malo como no tener autenticación. Se omite en el entorno
// "Testing" porque el TestServer de WebApplicationFactory no maneja TLS
// real; forzar la redirección ahí rompe todas las pruebas de integración
// con códigos de estado inesperados (307 en vez de 200/401/403).
if (!app.Environment.IsEnvironment("Testing"))
{
    app.UseHttpsRedirection();
}

// Cabeceras de seguridad básicas contra XSS/clickjacking/MIME-sniffing
app.Use(async (context, next) =>
{
    context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    context.Response.Headers.Append("X-Frame-Options", "DENY");
    context.Response.Headers.Append("Referrer-Policy", "strict-origin-when-cross-origin");
    await next();
});

app.UseRateLimiter();

app.UseAuthentication(); // SIEMPRE antes de UseAuthorization
app.UseAuthorization();

app.MapControllers();

app.Run();

// Necesario para que WebApplicationFactory<Program> funcione en las pruebas de integración
public partial class Program { }