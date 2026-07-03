using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly UserRepository _repository;
        private readonly InputValidationService _validator;
        private readonly PasswordService _passwordService;
        private readonly JwtService _jwtService;
        private readonly ILogger<AuthController> _logger;

        public AuthController(
            UserRepository repository,
            InputValidationService validator,
            PasswordService passwordService,
            JwtService jwtService,
            ILogger<AuthController> logger)
        {
            _repository = repository;
            _validator = validator;
            _passwordService = passwordService;
            _jwtService = jwtService;
            _logger = logger;
        }

        [HttpPost("register")]
        [EnableRateLimiting("auth")]
        public async Task<IActionResult> Register([FromBody] RegisterRequest request)
        {
            // Validación ANTES de tocar la base de datos. Nunca confiar
            // en que el cliente (frontend) ya validó — cualquiera puede
            // pegarle al endpoint directo con Postman/curl.
            if (!_validator.IsValidUsername(request.Username))
                return BadRequest(new { error = "Username inválido. Solo letras, números y guion bajo, 3-30 caracteres." });

            if (!_validator.IsValidEmail(request.Email))
                return BadRequest(new { error = "Email inválido." });

            if (!_validator.IsValidPassword(request.Password))
                return BadRequest(new { error = "La contraseña debe tener 8+ caracteres, mayúscula, minúscula, número y símbolo." });

            if (await _repository.ExistsAsync(request.Username, request.Email))
                return Conflict(new { error = "Username o email ya registrado." });

            var user = new User
            {
                Username = request.Username,
                Email = request.Email,
                PasswordHash = _passwordService.Hash(request.Password),
                Role = "User" // nunca se asigna rol desde el request del cliente
            };

            await _repository.CreateAsync(user);

            _logger.LogInformation("Nuevo usuario registrado: {Username}", user.Username);

            return Ok(new UserDto(user.UserId, user.Username, user.Email, user.Role));
        }

        [HttpPost("login")]
        [EnableRateLimiting("auth")] // limita intentos por IP -> mitiga fuerza bruta
        public async Task<IActionResult> Login([FromBody] LoginRequest request)
        {
            if (!_validator.IsValidUsername(request.Username))
            {
                // Mismo mensaje genérico que en credenciales incorrectas.
                // Si el mensaje fuera distinto ("usuario no existe" vs
                // "contraseña incorrecta"), un atacante podría enumerar
                // qué usernames existen en el sistema (user enumeration).
                _logger.LogWarning("Intento de login con username inválido desde {IP}", HttpContext.Connection.RemoteIpAddress);
                return Unauthorized(new { error = "Usuario o contraseña incorrectos." });
            }

            var user = await _repository.GetByUsernameAsync(request.Username);

            if (user is null || !_passwordService.Verify(request.Password, user.PasswordHash))
            {
                _logger.LogWarning(
                    "Intento de login fallido para {Username} desde {IP}",
                    request.Username, HttpContext.Connection.RemoteIpAddress);
                return Unauthorized(new { error = "Usuario o contraseña incorrectos." });
            }

            string token = _jwtService.GenerateToken(user);

            _logger.LogInformation("Login exitoso: {Username}", user.Username);

            return Ok(new { token, user = new UserDto(user.UserId, user.Username, user.Email, user.Role) });
        }
    }
}
