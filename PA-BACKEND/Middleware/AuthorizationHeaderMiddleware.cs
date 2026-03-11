using Microsoft.Extensions.Logging;
using System.Text.RegularExpressions;

namespace PA_BACKEND.Middleware
{
    public class AuthorizationHeaderMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<AuthorizationHeaderMiddleware> _logger;

        public AuthorizationHeaderMiddleware(RequestDelegate next, ILogger<AuthorizationHeaderMiddleware> logger)
        {
            _next = next;
            _logger = logger;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            var authHeader = context.Request.Headers["Authorization"].FirstOrDefault();
            
            // si no hay header, continuar normalmente
            if (string.IsNullOrWhiteSpace(authHeader))
            {
                await _next(context);
                return;
            }

            // si el header no tiene "Bearer ", agregarlo automáticamente
            if (!authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                // verificar si parece un jwt (formato base64url con 3 partes)
                if (IsValidJwtFormat(authHeader))
                {
                    _logger.LogDebug("Agregando 'Bearer ' al header Authorization");
                    context.Request.Headers["Authorization"] = $"Bearer {authHeader}";
                }
            }

            await _next(context);
        }

        private bool IsValidJwtFormat(string token)
        {
            // jwt tiene 3 partes separadas por puntos
            var parts = token.Split('.');
            if (parts.Length != 3)
                return false;

            // verificar que las partes tengan longitud razonable
            return parts[0].Length > 10 && parts[1].Length > 10 && parts[2].Length > 10;
        }
    }

    // extension method para registrar el middleware
    public static class AuthorizationHeaderMiddlewareExtensions
    {
        public static IApplicationBuilder UseAuthorizationHeaderFix(this IApplicationBuilder builder)
        {
            return builder.UseMiddleware<AuthorizationHeaderMiddleware>();
        }
    }
}
