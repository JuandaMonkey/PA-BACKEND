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

        #region Configuration Helpers
        // obtiene la clave JWT desde appsettings
        private string GetJwtKey() => _config["Jwt:Key"] ?? throw new InvalidOperationException("JWT Key not configured");

        // obtiene el emisor JWT desde appsettings
        private string GetJwtIssuer() => _config["Jwt:Issuer"] ?? throw new InvalidOperationException("JWT Issuer not configured");

        // obtiene la audiencia JWT desde appsettings
        private string GetJwtAudience() => _config["Jwt:Audience"] ?? throw new InvalidOperationException("JWT Audience not configured");

        // obtiene los minutos de expiración del JWT desde appsettings
        private int GetJwtExpirationMinutes() => int.Parse(_config["Jwt:ExpirationMinutes"] ?? "60");
        #endregion

        #region Generate Access Token
        public string GenerateAccessToken(int userId, string roleName)
        {
            return GenerateAccessToken(userId, roleName, Guid.NewGuid().ToString());
        }
        #endregion

        #region Generate Access Token with Token ID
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
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(GetJwtKey()));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            
            // creación del token jwt con tiempo de expiración desde appsettings
            var token = new JwtSecurityToken(
                issuer: GetJwtIssuer(),
                audience: GetJwtAudience(),
                claims: claims,
                expires: DateTime.UtcNow.AddMinutes(GetJwtExpirationMinutes()),
                notBefore: DateTime.UtcNow,
                signingCredentials: creds
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
        #endregion

        #region Generate Refresh Token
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

        #region Validate JWT Configuration
        private void ValidateJwtConfiguration()
        {
            var jwtKey = GetJwtKey();
            if (string.IsNullOrWhiteSpace(jwtKey))
                throw new InvalidOperationException("JWT Key no configurado");
            
            if (jwtKey.Length < 32) // mínimo 256 bits
                throw new InvalidOperationException("JWT Key debe tener al menos 32 caracteres");
        }
        #endregion

        #region Extract JWT Information
        public string ExtractJti(string accessToken)
        {
            if (string.IsNullOrWhiteSpace(accessToken))
                return string.Empty;

            try
            {
                var tokenHandler = new JwtSecurityTokenHandler();
                var jsonToken = tokenHandler.ReadJwtToken(accessToken);
                return jsonToken.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Jti)?.Value ?? string.Empty;
            }
            catch
            {
                return string.Empty;
            }
        }

        public DateTime ExtractExpiration(string accessToken)
        {
            if (string.IsNullOrWhiteSpace(accessToken))
                return DateTime.MinValue;

            try
            {
                var tokenHandler = new JwtSecurityTokenHandler();
                var jsonToken = tokenHandler.ReadJwtToken(accessToken);
                var expClaim = jsonToken.Claims.FirstOrDefault(c => c.Type == JwtRegisteredClaimNames.Exp);
                
                if (expClaim == null)
                    return DateTime.MinValue;

                var exp = long.Parse(expClaim.Value);
                return DateTimeOffset.FromUnixTimeSeconds(exp).UtcDateTime;
            }
            catch
            {
                return DateTime.MinValue;
            }
        }
        #endregion
    }
}