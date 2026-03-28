using Microsoft.Extensions.Logging;
using PA_BACKEND.Data.Interface;
using PA_BACKEND.DTOs.Auth;

namespace PA_BACKEND.Data.Repositories
{
    /// <summary>
    /// implementación del gateway que orquesta llamadas a los repositorios existentes.
    /// contiene la lógica de desencriptación y enrutamiento.
    /// </summary>
    public class GatewayRepository : IGatewayRepository
    {
        private readonly IAuthRepository _authRepository;
        private readonly ICryptoRepository _cryptoRepository;
        private readonly ILogger<GatewayRepository> _logger;

        public GatewayRepository(
            IAuthRepository authRepository,
            ICryptoRepository cryptoRepository,
            ILogger<GatewayRepository> logger)
        {
            _authRepository = authRepository;
            _cryptoRepository = cryptoRepository;
            _logger = logger;
        }

        public async Task<ResponseLoginDTO> AuthLoginAsync(
            string emailEncrypted, 
            string passwordEncrypted, 
            CancellationToken cancellationToken = default)
        {
            _logger.LogDebug("[Gateway] Processing auth_login");

            // Desencriptar credenciales
            var email = _cryptoRepository.Decrypt(emailEncrypted);
            var password = _cryptoRepository.Decrypt(passwordEncrypted);

            _logger.LogInformation("[Gateway] Login attempt for: {Email}", email);

            var requestLoginDTO = new RequestLoginDTO
            {
                Email = email,
                Password = password
            };

            return await _authRepository.LoginUserAsync(requestLoginDTO);
        }

        public async Task<ResponseLoginDTO> AuthRegisterAsync(
            RequestCryptoRegisterDTO cryptoDto, 
            CancellationToken cancellationToken = default)
        {
            _logger.LogDebug("[Gateway] Processing auth_register with encrypted fields");

            // desencriptar campos sensibles
            var email = _cryptoRepository.Decrypt(cryptoDto.EmailEncrypted);
            var password = _cryptoRepository.Decrypt(cryptoDto.PasswordEncrypted);
            var confirmPassword = _cryptoRepository.Decrypt(cryptoDto.ConfirmPasswordEncrypted);
            var phone = !string.IsNullOrEmpty(cryptoDto.PhoneEncrypted) 
                ? _cryptoRepository.Decrypt(cryptoDto.PhoneEncrypted) 
                : null;

            _logger.LogInformation("[Gateway] Register attempt for: {Email}", email);

            var registerDto = new RegisterUserDTO
            {
                FirstName = cryptoDto.FirstName,
                LastName = cryptoDto.LastName,
                Email = email,
                Password = password,
                ConfirmPassword = confirmPassword,
                Phone = phone
            };

            return await _authRepository.RegisterUserAsync(registerDto);
        }

        public async Task<ResponseLoginDTO> AuthRefreshAsync(
            string refreshTokenEncrypted, 
            CancellationToken cancellationToken = default)
        {
            _logger.LogDebug("[Gateway] Processing auth_refresh");
            
            // desencriptar refresh token
            var refreshToken = _cryptoRepository.Decrypt(refreshTokenEncrypted);
            
            return await _authRepository.RefreshTokenAsync(refreshToken);
        }

        public async Task AuthLogoutAsync(
            int userId, 
            string accessToken, 
            CancellationToken cancellationToken = default)
        {
            _logger.LogDebug("[Gateway] Processing auth_logout for user {UserId}", userId);
            await _authRepository.LogoutAsync(userId, accessToken);
        }

        public async Task AuthLogoutAllAsync(
            int userId, 
            CancellationToken cancellationToken = default)
        {
            _logger.LogDebug("[Gateway] Processing auth_logout_all for user {UserId}", userId);
            await _authRepository.RevokeAllUserSessionsAsync(userId);
        }
    }
}
