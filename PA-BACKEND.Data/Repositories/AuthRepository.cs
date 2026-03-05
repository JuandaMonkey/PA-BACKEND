using Npgsql;
using BCrypt.Net;
using Dapper;
using Microsoft.Extensions.Logging;
// dtos
using PA_BACKEND.DTOs.Auth;
using PA_BACKEND.DTOs.Common;
// interfaces
using PA_BACKEND.Data.Interface;

namespace PA_BACKEND.Data.Repositories
{
    public class AuthRepository : IAuthRepository
    {
        private readonly PostgreSQLConnection _connection;
        private readonly PostgreSQLConfiguration _configuration;
        private readonly ITokenRepository _tokenRepository;
        private readonly ILogger<AuthRepository> _logger;
        private readonly bool _isDevelopment;

        public AuthRepository(PostgreSQLConfiguration configuration, ITokenRepository tokenRepository, ILogger<AuthRepository> logger)
        {
            _configuration = configuration;
            _tokenRepository = tokenRepository;
            _logger = logger;
            _connection = new PostgreSQLConnection(_configuration.GetConnection().ConnectionString);
            // determina si estamos en modo desarrollo
            _isDevelopment = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") == "Development";
        }

        protected NpgsqlConnection GetConnection()
            => new NpgsqlConnection(_connection.ConnectionString);

        #region normalizar correo electrónico
        // normaliza el correo electrónico (trim y minúsculas)
        private string NormalizeEmail(string email)
            => email?.Trim().ToLowerInvariant() ?? string.Empty;
        #endregion

        #region validar correo electrónico
        // valida si el correo electrónico está registrado en la base de datos
        private async Task<bool> IsEmailRegisteredAsync(string email)
        {
            try
            {
                using var connection = GetConnection();
                await connection.OpenAsync();

                var result = await connection.QueryFirstOrDefaultAsync<int>(
                    "select * from public.fun_get_user_for_login(@Email)",
                    new { Email = email.Trim().ToLowerInvariant() }
                );

                return result > 0;
            }
            catch (Exception ex)
            {
                if (_isDevelopment)
                    _logger.LogError(ex, "error verificando registro de correo");
                return false;
            }
        }
        #endregion

        #region verificar usuario activo
        // verifica si el usuario está activo en la base de datos
        private async Task<bool> IsActiveUserAsync(string email)
        {
            try
            {
                using var connection = GetConnection();
                await connection.OpenAsync();

                var result = await connection.QueryFirstOrDefaultAsync<dynamic>(
                    "select * from public.fun_get_user_for_login(@Email)",
                    new { Email = email.Trim().ToLowerInvariant() }
                );

                return result?.is_active == true;
            }
            catch (Exception ex)
            {
                if (_isDevelopment)
                    _logger.LogError(ex, "error verificando estado de usuario");
                return false;
            }
        }
        #endregion
        
        #region registrar usuario (adoptante)
        // registra un nuevo usuario (adoptante) en la base de datos
        public async Task<ResponseLoginDTO> RegisterUserAsync(RegisterUserDTO registerUserDTO)
        {
            // valida que el objeto no sea nulo
            if (registerUserDTO == null)
                throw new ArgumentNullException(nameof(registerUserDTO));

            // valida que los campos requeridos no estén vacíos
            if (string.IsNullOrWhiteSpace(registerUserDTO.Email) || 
                string.IsNullOrWhiteSpace(registerUserDTO.Password) ||
                string.IsNullOrWhiteSpace(registerUserDTO.FirstName) ||
                string.IsNullOrWhiteSpace(registerUserDTO.LastName))
                throw new ArgumentException("Todos los campos son requeridos");

            try
            {
                // normaliza el correo electrónico
                var normalizedEmail = NormalizeEmail(registerUserDTO.Email);
                
                // verifica si el correo electrónico ya está registrado
                if (await IsEmailRegisteredAsync(normalizedEmail))
                    throw new InvalidOperationException(SecureMessages.UserAlreadyExists);

                // hashea la contraseña
                string hashedPassword = BCrypt.Net.BCrypt.HashPassword(registerUserDTO.Password);
                
                // genera un token de refresco
                string refreshToken = _tokenRepository.GenerateRefreshToken();

                using var connection = GetConnection();
                await connection.OpenAsync();
                
                // inicia una transacción
                using var transaction = await connection.BeginTransactionAsync();
                try
                {
                    var dbResult = await connection.QueryFirstOrDefaultAsync<(int UserId, string EmailHash)>(
                        "select * from public.fun_create_user(@p_first_name, @p_last_name, @p_email, @p_password_hash, @p_role_id, @p_phone)",
                        new {
                            p_first_name = registerUserDTO.FirstName.Trim(),
                            p_last_name = registerUserDTO.LastName.Trim(),
                            p_email = normalizedEmail,
                            p_password_hash = hashedPassword,
                            p_role_id = 2, // ADOPTANTE
                            p_phone = registerUserDTO.Phone?.Trim()
                        },
                        transaction
                    );

                    if (dbResult.UserId <= 0)
                        throw new InvalidOperationException("No se pudo registrar el usuario.");

                    // almacena el token de refresco
                    await StoreRefreshTokenAsync(dbResult.UserId, refreshToken, connection, transaction);
                    
                    // genera el token de acceso
                    string accessToken = _tokenRepository.GenerateAccessToken(dbResult.UserId, "ADOPTANTE", _tokenRepository.ExtractTokenId(refreshToken));
                    
                    // confirma la transacción
                    await transaction.CommitAsync();
                    
                    return new ResponseLoginDTO {
                        AccessToken = accessToken,
                        RefreshToken = refreshToken
                    };
                }
                catch
                {
                    // revierte la transacción en caso de error
                    await transaction.RollbackAsync();
                    throw;
                }
            }
            catch (Exception ex) when (!(ex is ArgumentException || ex is InvalidOperationException))
            {
                if (_isDevelopment)
                    _logger.LogError(ex, "error en registro de usuario");
                throw new InvalidOperationException(SecureMessages.InternalServerError);
            }
        }
        #endregion

        #region login usuario
        // login de usuario
        public async Task<ResponseLoginDTO> LoginUserAsync(RequestLoginDTO requestLoginDTO)
        {
            // validaciones iniciales
            if (requestLoginDTO == null)
                throw new ArgumentNullException(nameof(requestLoginDTO));

            // valida que el email y la contraseña no estén vacíos
            if (string.IsNullOrWhiteSpace(requestLoginDTO.Email) || 
                string.IsNullOrWhiteSpace(requestLoginDTO.Password))
                throw new ArgumentException("Email y contraseña son requeridos");

            try
            {
                var normalizedEmail = NormalizeEmail(requestLoginDTO.Email);

                using var connection = GetConnection();
                await connection.OpenAsync();
                
                // inicia una transacción
                using var transaction = await connection.BeginTransactionAsync();
                try
                {
                    var result = await connection.QueryFirstOrDefaultAsync<dynamic>(
                        "select * from public.fun_get_user_for_login(@Email)",
                        new { Email = normalizedEmail },
                        transaction
                    );

                    if (result == null)
                        throw new InvalidOperationException(SecureMessages.InvalidCredentials);

                    // verifica la contraseña
                    bool isPasswordValid = BCrypt.Net.BCrypt.Verify(requestLoginDTO.Password, result.password_hash);
                    if (!isPasswordValid)
                        throw new InvalidOperationException(SecureMessages.InvalidCredentials);

                    // política: revocar todos los refresh tokens anteriores del usuario en login
                    await RevokeAllUserRefreshTokensAsync(result.user_id, connection, transaction);

                    string refreshToken = _tokenRepository.GenerateRefreshToken();
                    await StoreRefreshTokenAsync(result.user_id, refreshToken, connection, transaction);

                    // genera el token de acceso
                    string accessToken = _tokenRepository.GenerateAccessToken(result.user_id, result.role_name, _tokenRepository.ExtractTokenId(refreshToken));

                    // confirma la transacción
                    await transaction.CommitAsync();

                    return new ResponseLoginDTO {
                        AccessToken = accessToken,
                        RefreshToken = refreshToken
                    };
                }
                catch
                {
                    // revierte la transacción en caso de error
                    await transaction.RollbackAsync();
                    throw;
                }
            }
            catch (Exception ex) when (!(ex is ArgumentException || ex is InvalidOperationException))
                {
                if (_isDevelopment)
                    _logger.LogError(ex, "error en inicio de sesión");
                throw new InvalidOperationException(SecureMessages.InternalServerError);
            }
        }
        #endregion

        #region almacena refresh token
        // almacena el refresh token en la base de datos
        private async Task StoreRefreshTokenAsync(int userId, string refreshToken, NpgsqlConnection connection, NpgsqlTransaction? transaction = null)
        {
            // valida los parámetros de entrada
            if (userId <= 0 || string.IsNullOrWhiteSpace(refreshToken))
                throw new ArgumentException("Parámetros inválidos para almacenar refresh token");

            // extrae el token id y el valor aleatorio del refresh token
            var tokenId = _tokenRepository.ExtractTokenId(refreshToken);
            var randomValue = _tokenRepository.ExtractRandomValue(refreshToken);

            // valida que el token id y el valor aleatorio sean válidos
            if (!Guid.TryParse(tokenId, out var tokenIdGuid) || string.IsNullOrWhiteSpace(randomValue))
                throw new ArgumentException("Formato de refresh token inválido");

            // hashea el valor aleatorio para almacenarlo en la base de datos
            string hashedRandomValue = BCrypt.Net.BCrypt.HashPassword(randomValue);

            await connection.ExecuteAsync(
                "select * from public.fun_insert_refresh_token(@p_user_id, @p_token_id, @p_token_hash, @p_expires_at)",
                new {
                    p_user_id = userId,
                    p_token_id = tokenIdGuid,
                    p_token_hash = hashedRandomValue,
                    p_expires_at = DateTime.UtcNow.AddDays(1)
                },
                transaction
            );
        }
        #endregion

        #region refresh token
        public async Task<ResponseLoginDTO> RefreshTokenAsync(string refreshToken)
        {
            // valida que el refresh token no sea nulo o vacío
            if (string.IsNullOrWhiteSpace(refreshToken))
                throw new ArgumentException("Refresh token es requerido");

            // extrae el token id y el valor aleatorio del refresh token
            var tokenId = _tokenRepository.ExtractTokenId(refreshToken);
            var randomValue = _tokenRepository.ExtractRandomValue(refreshToken);

            // valida que el token id y el valor aleatorio sean válidos
            if (!Guid.TryParse(tokenId, out var tokenIdGuid) || string.IsNullOrWhiteSpace(randomValue))
                throw new ArgumentException("Formato de refresh token inválido");

            using var connection = GetConnection();
            await connection.OpenAsync();
            
            // inicia una transacción
            using var transaction = await connection.BeginTransactionAsync();
            try
            {
                // búsqueda directa por token_id con bloqueo implícito
                var tokenRecord = await connection.QueryFirstOrDefaultAsync<dynamic>(
                    "select * from public.fun_get_refresh_token_by_token_id(@p_token_id) FOR UPDATE",
                    new { p_token_id = tokenIdGuid },
                    transaction
                );

                // valida que el token exista
                if (tokenRecord == null)
                    throw new InvalidOperationException(SecureMessages.InvalidToken);

                // valida que el hash del token sea válido
                bool isValidHash = BCrypt.Net.BCrypt.Verify(randomValue, tokenRecord.token_hash);
                if (!isValidHash || tokenRecord.is_revoked)
                    throw new InvalidOperationException(SecureMessages.InvalidToken);

                // valida que el token no haya expirado
                if (DateTime.UtcNow > tokenRecord.expires_at)
                    throw new InvalidOperationException(SecureMessages.TokenExpired);

                // revocar el token usado y crear uno nuevo
                await connection.ExecuteAsync(
                    "select * from public.fun_revoke_refresh_token(@p_token_id)",
                    new { p_token_id = tokenIdGuid },
                    transaction
                );

                // política: revocar todos los refresh tokens anteriores del usuario en refresh
                await RevokeAllUserRefreshTokensAsync(tokenRecord.user_id, connection, transaction);

                // genera un nuevo refresh token
                string newRefreshToken = _tokenRepository.GenerateRefreshToken();
                await StoreRefreshTokenAsync(tokenRecord.user_id, newRefreshToken, connection, transaction);

                // genera un nuevo access token
                string newAccessToken = _tokenRepository.GenerateAccessToken(tokenRecord.user_id, tokenRecord.role_name, _tokenRepository.ExtractTokenId(newRefreshToken));

                // confirma la transacción
                await transaction.CommitAsync();

                return new ResponseLoginDTO {
                    AccessToken = newAccessToken,
                    RefreshToken = newRefreshToken
                };
            }
            catch (Exception ex) when (!(ex is ArgumentException || ex is InvalidOperationException))
            {
                // rollback en caso de error
                await transaction.RollbackAsync();
                if (_isDevelopment)
                    _logger.LogError(ex, "error en refresh token");
                throw new InvalidOperationException(SecureMessages.InternalServerError);
            }
            catch
            {
                // rollback en caso de error inesperado
                await transaction.RollbackAsync();
                throw;
            }
        }
        #endregion

        #region gestión de refresh tokens
        // revoca todos los refresh tokens de un usuario excepto los más recientes (máximo 2)
        private async Task RevokeAllUserRefreshTokensAsync(int userId, NpgsqlConnection connection, NpgsqlTransaction transaction)
        {
            // valida que el user id sea válido
            if (userId <= 0)
                return;

            // usar la función que enforce el límite de dispositivos (máximo 2 por defecto)
            var revokedCount = await connection.QueryFirstOrDefaultAsync<int>(
                "select * from public.fun_enforce_refresh_token_limit(@p_user_id, @p_max_devices)",
                new { 
                    p_user_id = userId,
                    p_max_devices = 2 // límite de 2 dispositivos por usuario
                },
                transaction
            );

            // log solo en desarrollo, sin información sensible
            if (_isDevelopment && revokedCount > 0)
                _logger.LogInformation("tokens revocados para usuario {UserId}: {RevokedCount}", userId, revokedCount);
        }

        // revoca todas las sesiones de un usuario
        public async Task RevokeAllUserSessionsAsync(int userId)
        {
            // valida que el user id sea válido
            if (userId <= 0)
                throw new ArgumentException("ID de usuario inválido");

            try
            {
                using var connection = GetConnection();
                await connection.OpenAsync();
                
                using var transaction = await connection.BeginTransactionAsync();
                try
                {
                    // revocar todos los tokens (establecer límite en 0 para revocar todo)
                    var revokedCount = await connection.QueryFirstOrDefaultAsync<int>(
                        "select * from public.fun_enforce_refresh_token_limit(@p_user_id, @p_max_devices)",
                        new { 
                            p_user_id = userId,
                            p_max_devices = 0 // revocar todos
                        },
                        transaction
                    );

                    await transaction.CommitAsync();
                    
                    // log solo en desarrollo, sin información sensible
                    if (_isDevelopment)
                    {
                        _logger.LogInformation("sesiones revocadas para usuario {UserId}: {RevokedCount}", userId, revokedCount);
                    }
                }
                catch
                {
                    // rollback en caso de error
                    await transaction.RollbackAsync();
                    throw;
                }
            }
            catch (Exception ex) when (!(ex is ArgumentException))
            {
                // log solo en desarrollo para debugging, sin información sensible
                if (_isDevelopment)
                    _logger.LogError(ex, "error cerrando sesiones para usuario {UserId}", userId);
                throw new InvalidOperationException(SecureMessages.InternalServerError);
            }
        }
        #endregion
    }
}
