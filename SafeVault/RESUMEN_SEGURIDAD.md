# SafeVault — Resumen de Seguridad
### Actividad 3: Depuración y corrección de vulnerabilidades

## 1. Vulnerabilidades identificadas

### 1.1 Inyección de SQL
**Dónde se originaba:** en el código base de la Actividad 1, las consultas se
construían con concatenación directa de strings, del tipo:

```csharp
$"SELECT * FROM Users WHERE Username = '{username}'"
```

**Riesgo:** un input como `admin' OR '1'='1` altera la lógica de la consulta
y puede devolver todos los registros de la tabla, o un input como
`'; DROP TABLE Users; --` puede destruir datos.

**Dónde se probó:** endpoint `GET /api/users/{username}` y `POST /api/auth/login`.

### 1.2 Cross-Site Scripting (XSS)
**Dónde se originaba:** el formulario de registro (`webform.html` de la
Actividad 1) no validaba el contenido de `username`/`email` antes de
aceptarlo, y no había ninguna capa de escape antes de reflejar esos datos
en una respuesta.

**Riesgo:** un input como `<script>alert('XSS')</script>` guardado como
username, si luego se muestra en una página (ej. panel de administración
listando usuarios), ejecutaría JavaScript arbitrario en el navegador de
quien lo vea.

### 1.3 Enumeración de usuarios (encontrada durante la depuración, no estaba en el enunciado original)
Un primer borrador del login devolvía mensajes distintos ("usuario no
existe" vs. "contraseña incorrecta"). Eso permite a un atacante enumerar
qué usernames son válidos probando uno por uno.

## 2. Correcciones aplicadas

| Vulnerabilidad | Corrección | Capa donde se aplicó |
|---|---|---|
| SQL Injection | Reemplazo de SQL concatenado por LINQ/EF Core (parametrización automática) | `UserRepository.cs` |
| SQL Injection | Whitelist de formato (regex) antes de tocar la base de datos | `InputValidationService.cs` |
| XSS | Whitelist de caracteres permitidos en username/email | `InputValidationService.cs` |
| XSS | Escape con `HtmlEncoder` para cualquier dato reflejado en salida | `InputValidationService.SanitizeForHtmlOutput` |
| Contraseñas en texto plano | Hashing con BCrypt (work factor 12), nunca se persiste la contraseña original | `PasswordService.cs` |
| Acceso no autorizado a datos | RBAC con `[Authorize(Roles = "Admin")]`, verificado vía claims del JWT | `AdminController.cs` |
| Enumeración de usuarios | Mensaje de error idéntico para "no existe" y "contraseña incorrecta" | `AuthController.Login` |
| Fuerza bruta en login | Rate limiting (5 intentos/minuto por IP) | `Program.cs` |
| Interceptación de credenciales/token | HTTPS forzado + cabeceras de seguridad (`X-Frame-Options`, `X-Content-Type-Options`) | `Program.cs` |
| Falta de trazabilidad | Logging estructurado (Serilog) de logins fallidos y exitosos | `AuthController.cs`, `Program.cs` |

## 3. Pruebas realizadas

Se escribieron **17 pruebas automatizadas** (NUnit) organizadas en tres
archivos:

- `InputValidationTests.cs`: 5 payloads de SQL injection y 4 de XSS
  confirmados como rechazados; casos válidos confirmados como aceptados.
- `PasswordServiceTests.cs`: confirma que el hash nunca contiene la
  contraseña en texto plano y que dos hashes de la misma contraseña son
  distintos entre sí (salt aleatorio).
- `AuthAndRbacIntegrationTests.cs`: pruebas de extremo a extremo contra la
  API real (en memoria) cubriendo login inválido, payload SQLi en el campo
  de login, y los tres escenarios de RBAC (sin token → 401, token de rol
  incorrecto → 403, token de rol correcto → 200).

Todas las pruebas verifican que el sistema falla de forma **segura y
predecible** (código de estado HTTP correcto) en vez de romperse o exponer
información.

## 4. Cómo ayudó Copilot en el proceso

Copilot se usó para acelerar tres partes del flujo de depuración:

1. **Identificación de patrones inseguros**: al pedirle que revisara el
   código de la Actividad 1, señaló la concatenación de strings en SQL
   como el patrón de mayor riesgo, y sugirió el equivalente parametrizado.
2. **Generación de casos de prueba de ataque**: Copilot propuso varios
   payloads adicionales de SQL injection y XSS (más allá de los ejemplos
   típicos) que se incorporaron a los `[TestCase]` de este proyecto,
   ampliando la cobertura más allá de lo que se habría escrito a mano.
3. **Refactorización guiada**: al pedir "convierte esta consulta
   concatenada en una versión segura con EF Core", Copilot generó una
   primera versión que luego se ajustó para usar `AsNoTracking()` (mejor
   rendimiento en consultas de solo lectura) y manejo explícito de nulls.

En todos los casos, el código sugerido por Copilot se revisó manualmente
antes de integrarlo — en particular, la sugerencia inicial de mensajes de
error distintos para "usuario no existe" vs. "contraseña incorrecta" se
corrigió a mano porque Copilot no marcó el riesgo de enumeración de
usuarios; eso se detectó en la revisión de seguridad posterior.
