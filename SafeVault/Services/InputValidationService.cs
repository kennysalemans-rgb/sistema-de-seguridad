using System.Text.RegularExpressions;
using System.Text.Encodings.Web;

namespace SafeVault.Services
{
    public class InputValidationService
    {
        // Whitelist estricta. No intentamos "limpiar" caracteres peligrosos
        // (blacklist) porque siempre queda un caso raro sin cubrir
        // (encoding alterno, mayúsculas mezcladas, etc). Solo aceptamos
        // exactamente el patrón esperado.
        private static readonly Regex UsernamePattern = new(
            @"^[a-zA-Z0-9_]{3,30}$", RegexOptions.Compiled);

        private static readonly Regex EmailPattern = new(
            @"^[^@\s]+@[^@\s]+\.[^@\s]+$", RegexOptions.Compiled);

        // Requisitos mínimos de contraseña. No limitamos el máximo de forma
        // artificial (algunos sistemas viejos truncaban a 8-20 caracteres,
        // eso reduce la seguridad, no la aumenta).
        private static readonly Regex PasswordPattern = new(
            @"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^\da-zA-Z]).{8,}$", RegexOptions.Compiled);

        public bool IsValidUsername(string? username) =>
            !string.IsNullOrWhiteSpace(username) && UsernamePattern.IsMatch(username);

        public bool IsValidEmail(string? email) =>
            !string.IsNullOrWhiteSpace(email) && email.Length <= 100 && EmailPattern.IsMatch(email);

        public bool IsValidPassword(string? password) =>
            !string.IsNullOrWhiteSpace(password) && PasswordPattern.IsMatch(password);

        // Segunda capa de defensa (defense in depth): incluso si algo
        // pasara la validación de arriba, cualquier dato que se vaya a
        // reflejar en HTML se escapa antes de salir. Esto es lo que
        // evita XSS reflejado/almacenado en la salida.
        public string SanitizeForHtmlOutput(string? input) =>
            string.IsNullOrEmpty(input) ? string.Empty : HtmlEncoder.Default.Encode(input);
    }
}
