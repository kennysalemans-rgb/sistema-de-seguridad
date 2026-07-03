using Microsoft.EntityFrameworkCore;
using SafeVault.Models;

namespace SafeVault.Data
{
    public class UserRepository
    {
        private readonly AppDbContext _context;

        public UserRepository(AppDbContext context)
        {
            _context = context;
        }

        // VULNERABILIDAD QUE SE CORRIGIÓ (Actividad 3):
        // La versión insegura habría sido algo como:
        //   _context.Users.FromSqlRaw($"SELECT * FROM Users WHERE Username = '{username}'")
        // Eso permite que un username como  admin' OR '1'='1  altere la consulta.
        //
        // La versión correcta usa LINQ. EF Core traduce esto a SQL parametrizado
        // por debajo (sp_executesql con @p0), el motor de SQL Server nunca
        // interpreta el valor de username como parte del comando SQL.
        public async Task<User?> GetByUsernameAsync(string username)
        {
            return await _context.Users
                .AsNoTracking()
                .FirstOrDefaultAsync(u => u.Username == username);
        }

        public async Task<bool> ExistsAsync(string username, string email)
        {
            return await _context.Users
                .AsNoTracking()
                .AnyAsync(u => u.Username == username || u.Email == email);
        }

        public async Task<User> CreateAsync(User user)
        {
            _context.Users.Add(user);
            await _context.SaveChangesAsync();
            return user;
        }

        public async Task<List<User>> GetAllAsync()
        {
            return await _context.Users.AsNoTracking().ToListAsync();
        }
    }
}
