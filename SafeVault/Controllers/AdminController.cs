using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [Authorize(Roles = "Admin")] // Se evalúa ANTES de entrar a cualquier acción.
    // Un usuario con JWT válido pero rol "User" recibe 403 Forbidden aquí,
    // no 401 -> 401 significa "no sé quién eres", 403 significa
    // "sé quién eres, pero no tienes permiso". Esta distinción es parte
    // de lo que revisan en preguntas de certificación sobre RBAC.
    public class AdminController : ControllerBase
    {
        private readonly UserRepository _repository;

        public AdminController(UserRepository repository)
        {
            _repository = repository;
        }

        [HttpGet("users")]
        public async Task<IActionResult> GetAllUsers()
        {
            var users = await _repository.GetAllAsync();

            // Nunca devolver PasswordHash, aunque sea un endpoint de admin.
            // El admin necesita administrar usuarios, no ver hashes.
            var dtos = users.Select(u => new UserDto(u.UserId, u.Username, u.Email, u.Role));

            return Ok(dtos);
        }
    }
}
