using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using NUnit.Framework;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class AuthAndRbacIntegrationTests
    {
        private SafeVaultTestFactory _factory = null!;
        private HttpClient _client = null!;

        [SetUp]
        public void Setup()
        {
            _factory = new SafeVaultTestFactory();
            _client = _factory.CreateClient();
        }

        [TearDown]
        public void TearDown()
        {
            _client.Dispose();
            _factory.Dispose();
        }

        [Test]
        public async Task Login_ConUsuarioInexistente_DebeRetornar401()
        {
            var response = await _client.PostAsJsonAsync("/api/auth/login",
                new LoginRequest("usuario_que_no_existe", "ClaveX123!"));

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        }

        [Test]
        public async Task Login_ConPayloadSQLiEnUsername_DebeRetornar401SinRomperNada()
        {
            var response = await _client.PostAsJsonAsync("/api/auth/login",
                new LoginRequest("' OR '1'='1", "cualquiera"));

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        }

        [Test]
        public async Task Login_ConContraseñaIncorrecta_DebeRetornar401()
        {
            await RegistrarUsuario("kenny_test", "kenny@test.com", "ClaveFuerte123!");

            var response = await _client.PostAsJsonAsync("/api/auth/login",
                new LoginRequest("kenny_test", "ClaveIncorrecta999!"));

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        }

        [Test]
        public async Task Login_ConCredencialesCorrectas_DebeRetornarToken()
        {
            await RegistrarUsuario("kenny_ok", "kennyok@test.com", "ClaveFuerte123!");

            var response = await _client.PostAsJsonAsync("/api/auth/login",
                new LoginRequest("kenny_ok", "ClaveFuerte123!"));

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            var body = await response.Content.ReadFromJsonAsync<JsonElement>();
            Assert.That(body.GetProperty("token").GetString(), Is.Not.Null.And.Not.Empty);
        }

        [Test]
        public async Task Admin_SinToken_DebeRetornar401()
        {
            var response = await _client.GetAsync("/api/admin/users");
            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        }

        [Test]
        public async Task Admin_ConTokenDeRolUser_DebeRetornar403()
        {
            await RegistrarUsuario("usuario_normal", "normal@test.com", "ClaveFuerte123!");
            string token = await LoginYObtenerToken("usuario_normal", "ClaveFuerte123!");

            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var response = await _client.GetAsync("/api/admin/users");

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        }

        [Test]
        public async Task Admin_ConTokenDeRolAdmin_DebePermitirAcceso()
        {
            await RegistrarUsuario("admin_test", "admin@test.com", "ClaveFuerte123!");
            await PromoverAAdmin("admin_test");
            string token = await LoginYObtenerToken("admin_test", "ClaveFuerte123!");

            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var response = await _client.GetAsync("/api/admin/users");

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        }

        [Test]
        public async Task Register_ConPayloadXSSEnUsername_DebeRetornar400()
        {
            var response = await _client.PostAsJsonAsync("/api/auth/register",
                new RegisterRequest("<script>alert(1)</script>", "xss@test.com", "ClaveFuerte123!"));

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        }

        private async Task RegistrarUsuario(string username, string email, string password)
        {
            var response = await _client.PostAsJsonAsync("/api/auth/register",
                new RegisterRequest(username, email, password));

            if (!response.IsSuccessStatusCode)
            {
                string body = await response.Content.ReadAsStringAsync();
                Assert.Fail(
                    $"El registro de '{username}' falló con {response.StatusCode}. " +
                    $"Respuesta del servidor: {body}");
            }
        }

        private async Task<string> LoginYObtenerToken(string username, string password)
        {
            var response = await _client.PostAsJsonAsync("/api/auth/login", new LoginRequest(username, password));

            if (!response.IsSuccessStatusCode)
            {
                string body = await response.Content.ReadAsStringAsync();
                Assert.Fail(
                    $"El login de '{username}' falló con {response.StatusCode}. " +
                    $"Respuesta del servidor: {body}");
            }

            var responseBody = await response.Content.ReadFromJsonAsync<JsonElement>();
            return responseBody.GetProperty("token").GetString()!;
        }

        private async Task PromoverAAdmin(string username)
        {
            using var scope = _factory.Services.CreateScope();
            var context = scope.ServiceProvider.GetRequiredService<AppDbContext>();
            var user = context.Users.First(u => u.Username == username);
            user.Role = "Admin";
            await context.SaveChangesAsync();
        }
    }
}