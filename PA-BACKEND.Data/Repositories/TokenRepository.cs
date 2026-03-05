using System.Security.Claims;
using System.Text;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using System.Threading;
// interfaces
using PA_BACKEND.Data.Interface;
using PA_BACKEND.DTOs.Common;

namespace PA_BACKEND.Data.Repositories
{
    public class TokenRepository : ITokenRepository
    {
        private readonly IConfiguration _config;
        private readonly bool _isDevelopment;

        public TokenRepository(IConfiguration config)
        {
            _config = config;
            _isDevelopment = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") == "Development";
        }

        #region generar access token
        public string GenerateAccessToken(int userId, string roleName)
        {
            return GenerateAccessToken(userId, roleName, Guid.NewGuid().ToString());
        }

        public string GenerateAccessToken(int userId, string roleName, string tokenId)
        {
            // validar configuración jwt antes de generar token
            ValidateJwtConfiguration();

            // validación de parámetros críticos
            if (userId <= 0)
                throw new ArgumentException("ID de usuario inválido");
            
            if (string.IsNullOrWhiteSpace(roleName))
                throw new ArgumentException("Nombre de rol inválido");

            if (string.IsNullOrWhiteSpace(tokenId))
                throw new ArgumentException("Token ID inválido");

            // creación de claims para el token
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, userId.ToString()),
                new Claim(ClaimTypes.Role, roleName),
                new Claim(JwtRegisteredClaimNames.Jti, tokenId),
                new Claim(JwtRegisteredClaimNames.Iat, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString())
            };

            // generación de la clave de seguridad y las credenciales de firma
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["JWT_SECRET"] ?? throw new InvalidOperationException("JWT_SECRET no configurado")));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            
            // creación del token jwt con tiempo de expiración corto para mayor seguridad
            var token = new JwtSecurityToken(
                issuer: "PA-BACKEND",
                audience: "PA-BACKEND-Users",
                claims: claims,
                expires: DateTime.UtcNow.AddMinutes(20), // tiempo de expiración corto
                notBefore: DateTime.UtcNow,
                signingCredentials: creds
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
        #endregion

        #region generar refresh token
        public string GenerateRefreshToken()
        {
            // generar tokenId público (uuid)
            var tokenId = Guid.NewGuid().ToString();
            
            // generar randomValue seguro (32 bytes = 64 caracteres hex)
            var randomBytes = new byte[32];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(randomBytes);
            var randomValue = Convert.ToHexString(randomBytes).ToLower();
            
            // retornar token en formato tokenId.randomValue
            return $"{tokenId}.{randomValue}";
        }

        public string ExtractTokenId(string refreshToken)
        {
            if (string.IsNullOrWhiteSpace(refreshToken))
                return string.Empty;
            
            var parts = refreshToken.Split('.');
            return parts.Length >= 2 ? parts[0] : string.Empty;
        }

        public string ExtractRandomValue(string refreshToken)
        {
            if (string.IsNullOrWhiteSpace(refreshToken))
                return string.Empty;
            
            var parts = refreshToken.Split('.');
            return parts.Length >= 2 ? parts[1] : string.Empty;
        }
        #endregion

        #region validar configuración jwt
        private void ValidateJwtConfiguration()
        {
            var jwtSecret = _config["JWT_SECRET"];
            if (string.IsNullOrWhiteSpace(jwtSecret))
                throw new InvalidOperationException("JWT_SECRET no configurado");
            
            if (jwtSecret.Length < 32) // mínimo 256 bits
                throw new InvalidOperationException("JWT_SECRET debe tener al menos 32 caracteres");
        }
        #endregion
    }
}