using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class PasswordServiceTests
    {
        private PasswordService _passwordService = null!;

        [SetUp]
        public void Setup() => _passwordService = new PasswordService();

        [Test]
        public void Hash_NuncaGuardaLaContraseñaEnTextoPlano()
        {
            string plain = "MiContraseña123!";
            string hash = _passwordService.Hash(plain);

            Assert.That(hash, Does.Not.Contain(plain));
            Assert.That(hash, Does.StartWith("$2")); // formato estándar de BCrypt
        }

        [Test]
        public void Verify_ConContraseñaCorrecta_DebeRetornarTrue()
        {
            string plain = "MiContraseña123!";
            string hash = _passwordService.Hash(plain);

            Assert.That(_passwordService.Verify(plain, hash), Is.True);
        }

        [Test]
        public void Verify_ConContraseñaIncorrecta_DebeRetornarFalse()
        {
            string hash = _passwordService.Hash("MiContraseña123!");

            Assert.That(_passwordService.Verify("OtraContraseña", hash), Is.False);
        }

        [Test]
        public void Hash_MismaContraseñaDosVeces_GeneraHashesDistintos()
        {
            // BCrypt genera un salt random en cada llamada -> dos hashes de la
            // misma contraseña NUNCA deben ser iguales. Si lo fueran, un
            // atacante podría usar tablas rainbow precomputadas.
            string plain = "MiContraseña123!";
            string hash1 = _passwordService.Hash(plain);
            string hash2 = _passwordService.Hash(plain);

            Assert.That(hash1, Is.Not.EqualTo(hash2));
        }
    }
}
