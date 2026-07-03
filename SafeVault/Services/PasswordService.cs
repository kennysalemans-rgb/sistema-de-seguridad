namespace SafeVault.Services
{
    public class PasswordService
    {
        // Work factor 12: cada incremento duplica el costo computacional.
        // 12 es el balance recomendado actualmente entre seguridad
        // (resistencia a fuerza bruta) y no hacer esperar demasiado al
        // usuario en el login (~250-300ms en hardware normal).
        private const int WorkFactor = 12;

        public string Hash(string plainPassword) =>
            BCrypt.Net.BCrypt.HashPassword(plainPassword, workFactor: WorkFactor);

        public bool Verify(string plainPassword, string hash) =>
            BCrypt.Net.BCrypt.Verify(plainPassword, hash);
    }
}
