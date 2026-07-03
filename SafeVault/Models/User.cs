namespace SafeVault.Models
{
    public class User
    {
        public int UserId { get; set; }

        // Restringido por regex en InputValidationService antes de llegar aquí
        public string Username { get; set; } = string.Empty;

        public string Email { get; set; } = string.Empty;

        // Nunca se guarda la contraseña en texto plano, solo el hash de BCrypt
        public string PasswordHash { get; set; } = string.Empty;

        // RBAC: "Admin" o "User". String simple es suficiente para este proyecto;
        // si el sistema creciera a más roles/permisos granulares, se movería a
        // una tabla Roles separada con relación muchos-a-muchos.
        public string Role { get; set; } = "User";

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }

    // DTOs separados del modelo de EF Core: así el PasswordHash JAMÁS
    // se serializa por accidente en una respuesta JSON de la API.
    public record RegisterRequest(string Username, string Email, string Password);
    public record LoginRequest(string Username, string Password);
    public record UserDto(int UserId, string Username, string Email, string Role);
}
