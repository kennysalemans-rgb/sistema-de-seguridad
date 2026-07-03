using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [Authorize] // requiere JWT válido, cualquier rol -> protege contra acceso anónimo
    public class UsersController : ControllerBase
    {
        private readonly UserRepository _repository;
        private readonly InputValidationService _validator;

        public UsersController(UserRepository repository, InputValidationService validator)
        {
            _repository = repository;
            _validator = validator;
        }

        [HttpGet("{username}")]
        public async Task<IActionResult> GetByUsername(string username)
        {
            // VULNERABILIDAD CORREGIDA (Actividad 3):
            // Antes de validar, este endpoint pasaba "username" directo a una
            // consulta SQL concatenada. Ahora: (1) se valida el formato antes
            // de tocar la BD, (2) el repositorio usa LINQ/EF Core que
            // parametriza automáticamente.
            if (!_validator.IsValidUsername(username))
                return BadRequest(new { error = "Username inválido." });

            var user = await _repository.GetByUsernameAsync(username);
            if (user is null) return NotFound();

            return Ok(new UserDto(user.UserId, user.Username, user.Email, user.Role));
        }
    }
}
