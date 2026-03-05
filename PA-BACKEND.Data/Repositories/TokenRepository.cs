using System.Security.Claims;
using System.Text;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using System.Threading;
// interfaces
using PA_BACKEND.Data.Interface;

namespace PA_BACKEND.Data.Repositories
{
    public class TokenRepository : ITokenRepository
    {
        private readonly IConfiguration _config;

        public TokenRepository(IConfiguration config)
        {
            _config = config;
        }

        #region generar access token
        // método para generar un token de acceso
        public string GenerateAccessToken(int userId, string roleName)
        {
            return GenerateAccessToken(userId, roleName, Guid.NewGuid().ToString());
        }

        public string GenerateAccessToken(int userId, string roleName, string tokenId)
        {
            // validar configuración JWT antes de generar token
            ValidateJwtConfiguration();

            // creación de claims para el token con mayor entropía
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, userId.ToString()),
                new Claim(ClaimTypes.Role, roleName),
                new Claim(JwtRegisteredClaimNames.Jti, tokenId),
                new Claim("iat", DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString())
                // Temporalmente comentados para debugging
                // new Claim("nonce", GenerateNonce()),
                // new Claim("sid", GenerateSessionId())
            };

            // generación de la clave de seguridad y las credenciales de firma
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["JWT_SECRET"] ?? throw new InvalidOperationException("No se pudo obtener acceso.")));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            
            // creación del token JWT con tiempo de emisión preciso
            var token = new JwtSecurityToken(
                issuer: "PA-BACKEND",
                audience: "PA-BACKEND-Users",
                claims: claims,
                expires: DateTime.UtcNow.AddMinutes(20),
                notBefore: DateTime.UtcNow.AddMilliseconds(-1),
                signingCredentials: creds
            );

            // retorno del token como string
            return new JwtSecurityTokenHandler().WriteToken(token);
        }
        #endregion

        #region generar refresh token
        // método para generar refresh token
        public string GenerateRefreshToken()
        {
            // generar tokenId público (UUID)
            var tokenId = Guid.NewGuid().ToString();
            
            // generar randomValue seguro (32 bytes = 64 caracteres hex)
            var randomBytes = new byte[32];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(randomBytes);
            var randomValue = Convert.ToHexString(randomBytes).ToLower();
            
            // retornar token en formato tokenId.randomValue
            return $"{tokenId}.{randomValue}";
        }

        // método para extraer tokenId del refresh token
        public string ExtractTokenId(string refreshToken)
        {
            var parts = refreshToken.Split('.');
            return parts.Length >= 2 ? parts[0] : string.Empty;
        }

        // método para extraer randomValue del refresh token
        public string ExtractRandomValue(string refreshToken)
        {
            var parts = refreshToken.Split('.');
            return parts.Length >= 2 ? parts[1] : string.Empty;
        }
        #endregion

        #region generar nonce
        // método para generar nonce
        private string GenerateNonce()
        {
            var nonceBytes = new byte[32]; // aumentado a 32 bytes para mayor seguridad
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(nonceBytes);
            return Convert.ToHexString(nonceBytes).ToLower();
        }
        #endregion

        #region generar session id
        // método para generar ID de sesión único con entropía adicional
        private string GenerateSessionId()
        {
            var sessionIdBytes = new byte[16]; // aumentado a 16 bytes
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(sessionIdBytes);
            
            // combinar timestamp, contador y random bytes para máxima entropía
            var timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var counter = Interlocked.Increment(ref _sessionCounter);
            
            return $"{timestamp:x}-{counter:x}-{Convert.ToHexString(sessionIdBytes).ToLower()}";
        }
        #endregion

        // contador atómico para evitar colisiones
        private static long _sessionCounter = 0;

        #region validar configuración jwt
        // método para validar la configuración JWT
        private void ValidateJwtConfiguration()
        {
            if (string.IsNullOrWhiteSpace(_config["JWT_SECRET"]))
                throw new InvalidOperationException("JWT Secret no configurada");
            
            var key = _config["JWT_SECRET"];
            if (key.Length < 32) // mínimo 256 bits
                throw new InvalidOperationException("JWT Secret debe tener al menos 32 caracteres");
        }
        #endregion
    }
}