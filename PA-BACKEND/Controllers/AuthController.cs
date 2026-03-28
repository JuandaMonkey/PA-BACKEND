using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.IdentityModel.Tokens.Jwt;
using PA_BACKEND.Data.Interface;
using PA_BACKEND.DTOs.Auth;
using PA_BACKEND.DTOs.Common;

namespace PA_BACKEND.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [ApiExplorerSettings(IgnoreApi = true)]
    public class AuthController : ControllerBase
    {
        private readonly IAuthRepository _authRepository;
        private readonly ICryptoRepository _cryptoRepository;
        private readonly ILogger<AuthController> _logger;

        public AuthController(IAuthRepository authRepository, ICryptoRepository cryptoRepository, ILogger<AuthController> logger)
        {
            _authRepository = authRepository;
            _cryptoRepository = cryptoRepository;
            _logger = logger;
        }

        #region registrar usuario (adoptante)
        [HttpPost("register-client")]
        public async Task<IActionResult> Register([FromBody] RegisterUserDTO registerUserDTO)
        {
            try
            {
                var result = await _authRepository.RegisterUserAsync(registerUserDTO);
                return Ok(ResponseAPIHelper.SuccessResult(result, SecureMessages.RegistrationSuccess));
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message, ErrorCodes.ValidationError));
            }
            catch (InvalidOperationException)
            {
                return BadRequest(ResponseAPIHelper.Fail(SecureMessages.UserAlreadyExists, ErrorCodes.UserExists));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail(SecureMessages.InternalServerError, ErrorCodes.InternalError));
            }
        }
        #endregion

        #region login usuario
        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] RequestCryptoLoginDTO request)
        {
            try
            {
                if (request == null)
                    return BadRequest(ResponseAPIHelper.Fail(SecureMessages.InvalidCredentials, ErrorCodes.ValidationError));

                if (string.IsNullOrEmpty(request.Email) || string.IsNullOrEmpty(request.Password))
                    return BadRequest(ResponseAPIHelper.Fail(SecureMessages.InvalidCredentials, ErrorCodes.ValidationError));

                // Validar timestamp anti-replay (desencriptar primero)
                var expDecrypted = _cryptoRepository.Decrypt(request.Exp ?? "");
                _cryptoRepository.ValidateTimestamp(expDecrypted, maxMinutes: 5);

                var email = _cryptoRepository.Decrypt(request.Email);
                var password = _cryptoRepository.Decrypt(request.Password);

                _logger.LogInformation("Email desencriptado: {Email}", email);
                _logger.LogInformation("Password desencriptado length: {Length}", password?.Length ?? 0);

                var requestLoginDTO = new RequestLoginDTO
                {
                    Email = email,
                    Password = password
                };

                var result = await _authRepository.LoginUserAsync(requestLoginDTO);
                return Ok(ResponseAPIHelper.SuccessResult(result, SecureMessages.LoginSuccess));
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message, ErrorCodes.ValidationError));
            }
            catch (InvalidOperationException)
            {
                return BadRequest(ResponseAPIHelper.Fail(SecureMessages.InvalidCredentials, ErrorCodes.AuthenticationFailed));
            }
            catch (CryptographicException ex)
            {
                _logger.LogError(ex, "Decryption failed during login");
                return BadRequest(ResponseAPIHelper.Fail("Error de desencriptación: " + ex.Message, ErrorCodes.AuthenticationFailed));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail(SecureMessages.InternalServerError, ErrorCodes.InternalError));
            }
        }
        #endregion

        #region refresh token
        [HttpPost("refresh")]
        public async Task<IActionResult> RefreshToken([FromBody] RequestRefreshTokenDTO requestRefreshTokenDTO)
        {
            try
            {
                if (requestRefreshTokenDTO?.RefreshToken == null)
                    return BadRequest(ResponseAPIHelper.Fail(SecureMessages.InvalidToken, ErrorCodes.ValidationError));
                
                var result = await _authRepository.RefreshTokenAsync(requestRefreshTokenDTO.RefreshToken);
                return Ok(ResponseAPIHelper.SuccessResult(result, SecureMessages.RefreshSuccess));
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message, ErrorCodes.ValidationError));
            }
            catch (InvalidOperationException)
            {
                return BadRequest(ResponseAPIHelper.Fail(SecureMessages.InvalidToken, ErrorCodes.TokenInvalid));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail(SecureMessages.InternalServerError, ErrorCodes.InternalError));
            }
        }
        #endregion

        #region logout usuario
        [HttpPost("logout")]
        [Authorize]
        public async Task<IActionResult> Logout([FromBody] LogoutRequestDTO request)
        {
            try
            {
                var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
                
                if (userIdClaim == null || !int.TryParse(userIdClaim.Value ?? "", out var userId))
                {
                    return Unauthorized(ResponseAPIHelper.Fail(SecureMessages.InvalidToken, ErrorCodes.TokenInvalid));
                }

                var accessToken = Request.Headers["Authorization"].ToString().Replace("Bearer ", "");
                await _authRepository.LogoutAsync(userId, accessToken);
                return Ok(ResponseAPIHelper.Success(SecureMessages.SessionRevoked));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail(SecureMessages.InternalServerError, ErrorCodes.InternalError));
            }
        }
        #endregion

        #region logout todos los dispositivos
        [HttpPost("logout-all")]
        [Authorize]
        public async Task<IActionResult> LogoutAllDevices()
        {
            try
            {
                var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
                
                if (userIdClaim == null || !int.TryParse(userIdClaim.Value ?? "", out var userId))
                {
                    return Unauthorized(ResponseAPIHelper.Fail(SecureMessages.InvalidToken, ErrorCodes.TokenInvalid));
                }

                await _authRepository.RevokeAllUserSessionsAsync(userId);
                return Ok(ResponseAPIHelper.Success(SecureMessages.SessionRevokedAll));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail(SecureMessages.InternalServerError, ErrorCodes.InternalError));
            }
        }
        #endregion
    }
}
