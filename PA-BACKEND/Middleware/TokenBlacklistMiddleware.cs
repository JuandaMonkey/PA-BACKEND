using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Configuration;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Dapper;

namespace PA_BACKEND.Middleware
{
    public class TokenBlacklistMiddleware
    {
        private readonly RequestDelegate _next;
        private readonly ILogger<TokenBlacklistMiddleware> _logger;
        private readonly string _connectionString;

        public TokenBlacklistMiddleware(RequestDelegate next, ILogger<TokenBlacklistMiddleware> logger, IConfiguration configuration)
        {
            _next = next;
            _logger = logger;
            _connectionString = configuration.GetConnectionString("DefaultConnection") 
                ?? throw new InvalidOperationException("Connection string not configured");
        }

        public async Task InvokeAsync(HttpContext context)
        {
            // solo verificar endpoints que requieren autorización
            var endpoint = context.GetEndpoint();
            if (endpoint == null)
            {
                await _next(context);
                return;
            }

            var authorizeData = endpoint.Metadata.GetMetadata<Microsoft.AspNetCore.Authorization.IAuthorizeData>();
            if (authorizeData == null)
            {
                await _next(context);
                return;
            }

            // extraer token del header
            var authHeader = context.Request.Headers["Authorization"].FirstOrDefault();
            if (string.IsNullOrWhiteSpace(authHeader))
            {
                await _next(context);
                return;
            }

            // remover "Bearer " si existe
            var token = authHeader.Replace("Bearer ", "", StringComparison.OrdinalIgnoreCase);
            
            if (string.IsNullOrWhiteSpace(token))
            {
                await _next(context);
                return;
            }

            try
            {
                // extraer jti del token
                var tokenHandler = new JwtSecurityTokenHandler();
                var jsonToken = tokenHandler.ReadJwtToken(token);
                var jti = jsonToken.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Jti)?.Value;

                if (!string.IsNullOrWhiteSpace(jti))
                {
                    // verificar si está en la lista negra
                    if (await IsTokenBlacklisted(jti))
                    {
                        context.Response.StatusCode = 401;
                        context.Response.ContentType = "application/json";
                        
                        var response = new
                        {
                            Success = false,
                            Message = "Token has been revoked",
                            ErrorCode = "TOKEN_REVOKED"
                        };
                        
                        await context.Response.WriteAsJsonAsync(response);
                        return;
                    }
                }
            }
            catch (Exception)
            {
                // en caso de error, permitimos el paso (fail-safe)
            }

            await _next(context);
        }

        private async Task<bool> IsTokenBlacklisted(string jti)
        {
            try
            {
                using var connection = new Npgsql.NpgsqlConnection(_connectionString);
                await connection.OpenAsync();

                var result = await connection.QueryFirstOrDefaultAsync<bool>(
                    "SELECT * FROM public.fun_is_token_blacklisted(@p_jti)",
                    new { p_jti = Guid.Parse(jti) }
                );

                return result;
            }
            catch (Exception)
            {
                return false; // fail-safe: si hay error, asumimos que no está en lista negra
            }
        }
    }

    // extension method para registrar el middleware
    public static class TokenBlacklistMiddlewareExtensions
    {
        public static IApplicationBuilder UseTokenBlacklistValidation(this IApplicationBuilder builder)
        {
            return builder.UseMiddleware<TokenBlacklistMiddleware>();
        }
    }
}
