using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class InputValidationTests
    {
        private InputValidationService _validator = null!;

        [SetUp]
        public void Setup() => _validator = new InputValidationService();

        // --- SQL Injection: estos payloads NUNCA deben pasar como username válido ---
        [TestCase("admin' OR '1'='1")]
        [TestCase("'; DROP TABLE Users; --")]
        [TestCase("admin'--")]
        [TestCase("1' UNION SELECT * FROM Users--")]
        [TestCase("' OR 1=1 --")]
        public void Username_ConPayloadSQLi_DebeSerRechazado(string payload)
        {
            Assert.That(_validator.IsValidUsername(payload), Is.False,
                $"El payload de SQL injection '{payload}' no debió pasar la validación.");
        }

        // --- XSS: tampoco deben pasar como username, y si se sanitizan, deben quedar escapados ---
        [TestCase("<script>alert('XSS')</script>")]
        [TestCase("<img src=x onerror=alert(1)>")]
        [TestCase("javascript:alert(1)")]
        [TestCase("<svg/onload=alert(1)>")]
        public void Username_ConPayloadXSS_DebeSerRechazado(string payload)
        {
            Assert.That(_validator.IsValidUsername(payload), Is.False,
                $"El payload XSS '{payload}' no debió pasar la validación de username.");
        }

        [Test]
        public void SanitizeForHtmlOutput_DebeEscaparEtiquetasScript()
        {
            string malicious = "<script>alert('XSS')</script>";
            string sanitized = _validator.SanitizeForHtmlOutput(malicious);

            Assert.That(sanitized, Does.Not.Contain("<script>"));
            Assert.That(sanitized, Does.Contain("&lt;script&gt;"));
        }

        // --- Casos válidos: la validación no debe ser tan estricta que rompa datos legítimos ---
        [TestCase("kenny_dev")]
        [TestCase("Usuario123")]
        public void Username_Valido_DebeSerAceptado(string username) =>
            Assert.That(_validator.IsValidUsername(username), Is.True);

        [TestCase("kenny@example.com")]
        [TestCase("test.user@dominio.com.ni")]
        public void Email_Valido_DebeSerAceptado(string email) =>
            Assert.That(_validator.IsValidEmail(email), Is.True);

        [TestCase("short1!")]        // muy corta
        [TestCase("todaminuscula1!")] // sin mayúscula
        [TestCase("SINNUMEROS!")]     // sin dígito
        [TestCase("SinSimbolo123")]   // sin símbolo
        public void Password_Debil_DebeSerRechazada(string password) =>
            Assert.That(_validator.IsValidPassword(password), Is.False);

        [Test]
        public void Password_Fuerte_DebeSerAceptada() =>
            Assert.That(_validator.IsValidPassword("Kenny#Segura2026"), Is.True);
    }
}
