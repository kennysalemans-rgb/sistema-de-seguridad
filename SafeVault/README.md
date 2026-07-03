# SafeVault

API segura construida en las 3 actividades: código base validado (Act. 1),
autenticación + RBAC con JWT (Act. 2), y depuración de vulnerabilidades
SQLi/XSS con pruebas automatizadas (Act. 3).

## Setup

Desde la carpeta `SafeVault/` (el proyecto principal, no el de tests):

```bash
dotnet user-secrets init

# Genera una key random de 32+ caracteres para firmar los JWT.
# En PowerShell/bash con openssl:
openssl rand -base64 32

dotnet user-secrets set "Jwt:Key" "PEGA_AQUI_LA_KEY_GENERADA"
dotnet user-secrets set "ConnectionStrings:DefaultConnection" "Server=localhost;Database=SafeVaultDb;Trusted_Connection=True;TrustServerCertificate=True;"
```

Luego, la migración inicial:

```bash
dotnet ef migrations add InitialCreate
dotnet ef database update
```

Correr la API:

```bash
dotnet run
```

Correr las pruebas (desde la raíz que contiene ambas carpetas):

```bash
dotnet test
```

## Endpoints

| Método | Ruta | Auth requerida | Descripción |
|---|---|---|---|
| POST | `/api/auth/register` | No | Registra un usuario nuevo (rol `User` por defecto) |
| POST | `/api/auth/login` | No | Devuelve un JWT si las credenciales son correctas |
| GET | `/api/users/{username}` | Sí (cualquier rol) | Consulta un usuario por username |
| GET | `/api/admin/users` | Sí (solo rol `Admin`) | Lista todos los usuarios |

## Primer usuario admin

Como el registro siempre asigna rol `User`, el primer admin se promueve
manualmente en la base de datos:

```sql
UPDATE Users SET Role = 'Admin' WHERE Username = 'tu_usuario';
```

En un sistema de producción real, esto se reemplazaría por un rol
`SuperAdmin` con endpoint dedicado para promover usuarios — queda fuera del
alcance de esta actividad, pero es la siguiente mejora natural del proyecto.
