using Npgsql;
using BCrypt.Net;
using Dapper;
using Microsoft.Extensions.Logging;
// dtos
using PA_BACKEND.DTOs.Auth;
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

        public AuthRepository(PostgreSQLConfiguration configuration, ITokenRepository tokenRepository, ILogger<AuthRepository> logger)
        {
            _configuration = configuration;
            _tokenRepository = tokenRepository;
            _logger = logger;
            _connection = new PostgreSQLConnection(_configuration.GetConnection().ConnectionString);
        }

        protected NpgsqlConnection GetConnection()
            => new NpgsqlConnection(_connection.ConnectionString);

        #region validar correo electrónico
        private async Task<bool> IsEmailRegisteredAsync(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
                return false;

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
                _logger.LogError(ex, "Error verificando registro de correo electrónico");
                return false;
            }
        }
        #endregion

        #region verificar usuario activo
        private async Task<bool> IsActiveUserAsync(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
                return false;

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
                _logger.LogError(ex, "Error verificando estado de usuario");
                return false;
            }
        }
        #endregion
        
        #region registrar usuario (adoptante)
        public async Task<ResponseLoginDTO> RegisterUserAsync(RegisterUserDTO registerUserDTO)
        {
            if (registerUserDTO == null)
                throw new ArgumentNullException(nameof(registerUserDTO));

            if (string.IsNullOrWhiteSpace(registerUserDTO.Email) || 
                string.IsNullOrWhiteSpace(registerUserDTO.Password) ||
                string.IsNullOrWhiteSpace(registerUserDTO.FirstName) ||
                string.IsNullOrWhiteSpace(registerUserDTO.LastName))
                throw new ArgumentException("Todos los campos son requeridos");

            if (registerUserDTO.Password.Length < 8)
                throw new ArgumentException("La contraseña debe tener al menos 8 caracteres");

            try
            {
                var normalizedEmail = registerUserDTO.Email.Trim().ToLowerInvariant();
                
                if (await IsEmailRegisteredAsync(normalizedEmail))
                    throw new InvalidOperationException("El correo electrónico ya está registrado.");

                string hashedPassword = BCrypt.Net.BCrypt.HashPassword(registerUserDTO.Password);
                string refreshToken = _tokenRepository.GenerateRefreshToken();

                using var connection = GetConnection();
                await connection.OpenAsync();
                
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

                    await StoreRefreshTokenAsync(dbResult.UserId, refreshToken, connection, transaction);
                    
                    string accessToken = _tokenRepository.GenerateAccessToken(dbResult.UserId, "ADOPTANTE", _tokenRepository.ExtractTokenId(refreshToken));
                    
                    await transaction.CommitAsync();
                    
                    return new ResponseLoginDTO {
                        AccessToken = accessToken,
                        RefreshToken = refreshToken
                    };
                }
                catch
                {
                    await transaction.RollbackAsync();
                    throw;
                }
            }
            catch (Exception ex) when (!(ex is ArgumentException || ex is InvalidOperationException))
            {
                _logger.LogError(ex, "Error al registrar usuario");
                throw new InvalidOperationException("Error al procesar el registro. Por favor, intente nuevamente.");
            }
        }
        #endregion

        #region login usuario
        public async Task<ResponseLoginDTO> LoginUserAsync(RequestLoginDTO requestLoginDTO)
        {
            if (requestLoginDTO == null)
                throw new ArgumentNullException(nameof(requestLoginDTO));

            if (string.IsNullOrWhiteSpace(requestLoginDTO.Email) || 
                string.IsNullOrWhiteSpace(requestLoginDTO.Password))
                throw new ArgumentException("Email y contraseña son requeridos");

            try
            {
                var normalizedEmail = requestLoginDTO.Email.Trim().ToLowerInvariant();

                using var connection = GetConnection();
                await connection.OpenAsync();
                
                using var transaction = await connection.BeginTransactionAsync();
                try
                {
                    var result = await connection.QueryFirstOrDefaultAsync<dynamic>(
                        "select * from public.fun_get_user_for_login(@Email)",
                        new { Email = normalizedEmail },
                        transaction
                    );

                    if (result == null)
                        throw new InvalidOperationException("Credenciales inválidas.");

                    bool isPasswordValid = BCrypt.Net.BCrypt.Verify(requestLoginDTO.Password, result.password_hash);
                    if (!isPasswordValid)
                        throw new InvalidOperationException("Credenciales inválidas.");

                    // Política: Revocar todos los refresh tokens anteriores del usuario en login
                    await RevokeAllUserRefreshTokensAsync(result.user_id, connection, transaction);

                    string refreshToken = _tokenRepository.GenerateRefreshToken();
                    await StoreRefreshTokenAsync(result.user_id, refreshToken, connection, transaction);

                    string accessToken = _tokenRepository.GenerateAccessToken(result.user_id, result.role_name, _tokenRepository.ExtractTokenId(refreshToken));

                    await transaction.CommitAsync();

                    return new ResponseLoginDTO {
                        AccessToken = accessToken,
                        RefreshToken = refreshToken
                    };
                }
                catch
                {
                    await transaction.RollbackAsync();
                    throw;
                }
            }
            catch (Exception ex) when (!(ex is ArgumentException || ex is InvalidOperationException))
            {
                _logger.LogError(ex, "Error al iniciar sesión");
                throw new InvalidOperationException("Error al procesar el inicio de sesión. Por favor, intente nuevamente.");
            }
        }
        #endregion

        #region refresh token
        private async Task StoreRefreshTokenAsync(int userId, string refreshToken, NpgsqlConnection connection, NpgsqlTransaction transaction = null)
        {
            if (userId <= 0 || string.IsNullOrWhiteSpace(refreshToken))
                throw new ArgumentException("Parámetros inválidos para almacenar refresh token");

            var tokenId = _tokenRepository.ExtractTokenId(refreshToken);
            var randomValue = _tokenRepository.ExtractRandomValue(refreshToken);

            if (!Guid.TryParse(tokenId, out var tokenIdGuid) || string.IsNullOrWhiteSpace(randomValue))
                throw new ArgumentException("Formato de refresh token inválido");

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

        public async Task<ResponseLoginDTO> RefreshTokenAsync(string refreshToken)
        {
            if (string.IsNullOrWhiteSpace(refreshToken))
                throw new ArgumentException("Refresh token es requerido");

            var tokenId = _tokenRepository.ExtractTokenId(refreshToken);
            var randomValue = _tokenRepository.ExtractRandomValue(refreshToken);

            if (!Guid.TryParse(tokenId, out var tokenIdGuid) || string.IsNullOrWhiteSpace(randomValue))
                throw new ArgumentException("Formato de refresh token inválido");

            using var connection = GetConnection();
            await connection.OpenAsync();
            
            using var transaction = await connection.BeginTransactionAsync();
            try
            {
                // Búsqueda directa por token_id con bloqueo implícito
                var tokenRecord = await connection.QueryFirstOrDefaultAsync<dynamic>(
                    "select * from public.fun_get_refresh_token_by_token_id(@p_token_id) FOR UPDATE",
                    new { p_token_id = tokenIdGuid },
                    transaction
                );

                if (tokenRecord == null)
                    throw new InvalidOperationException("Refresh token inválido.");

                bool isValidHash = BCrypt.Net.BCrypt.Verify(randomValue, tokenRecord.token_hash);
                if (!isValidHash || tokenRecord.is_revoked)
                    throw new InvalidOperationException("Refresh token inválido.");

                if (DateTime.UtcNow > tokenRecord.expires_at)
                    throw new InvalidOperationException("Refresh token expirado.");

                // Revocar el token usado y crear uno nuevo
                await connection.ExecuteAsync(
                    "select * from public.fun_revoke_refresh_token(@p_token_id)",
                    new { p_token_id = tokenIdGuid },
                    transaction
                );

                // Política: Revocar todos los refresh tokens anteriores del usuario en refresh
                await RevokeAllUserRefreshTokensAsync(tokenRecord.user_id, connection, transaction);

                string newRefreshToken = _tokenRepository.GenerateRefreshToken();
                await StoreRefreshTokenAsync(tokenRecord.user_id, newRefreshToken, connection, transaction);

                string newAccessToken = _tokenRepository.GenerateAccessToken(tokenRecord.user_id, tokenRecord.role_name, _tokenRepository.ExtractTokenId(newRefreshToken));

                await transaction.CommitAsync();

                return new ResponseLoginDTO {
                    AccessToken = newAccessToken,
                    RefreshToken = newRefreshToken
                };
            }
            catch
            {
                await transaction.RollbackAsync();
                throw;
            }
        }
        #endregion

        #region cerrar sesión en todos los dispositivos
        private async Task RevokeAllUserRefreshTokensAsync(int userId, NpgsqlConnection connection, NpgsqlTransaction transaction)
        {
            if (userId <= 0)
                return;

            // Usar la función que enforce el límite de dispositivos (máximo 2 por defecto)
            var revokedCount = await connection.QueryFirstOrDefaultAsync<int>(
                "select * from public.fun_enforce_refresh_token_limit(@p_user_id, @p_max_devices)",
                new { 
                    p_user_id = userId,
                    p_max_devices = 2 // Límite de 2 dispositivos por usuario
                },
                transaction
            );

            if (revokedCount > 0)
            {
                _logger.LogInformation("Revocados {RevokedCount} refresh tokens excedentes para usuario {UserId}", revokedCount, userId);
            }
        }

        public async Task RevokeAllUserSessionsAsync(int userId)
        {
            if (userId <= 0)
                throw new ArgumentException("ID de usuario inválido");

            try
            {
                using var connection = GetConnection();
                await connection.OpenAsync();
                
                using var transaction = await connection.BeginTransactionAsync();
                try
                {
                    // Revocar todos los tokens (establecer límite en 0 para revocar todo)
                    var revokedCount = await connection.QueryFirstOrDefaultAsync<int>(
                        "select * from public.fun_enforce_refresh_token_limit(@p_user_id, @p_max_devices)",
                        new { 
                            p_user_id = userId,
                            p_max_devices = 0 // Revocar todos
                        },
                        transaction
                    );

                    await transaction.CommitAsync();
                    
                    _logger.LogInformation("Sesión cerrada en todos los dispositivos para usuario {UserId}. Tokens revocados: {RevokedCount}", 
                        userId, revokedCount);
                }
                catch
                {
                    await transaction.RollbackAsync();
                    throw;
                }
            }
            catch (Exception ex) when (!(ex is ArgumentException))
            {
                _logger.LogError(ex, "Error cerrando todas las sesiones del usuario {UserId}", userId);
                throw new InvalidOperationException("Error al cerrar sesiones. Por favor, intente nuevamente.");
            }
        }
        #endregion
    }
}
