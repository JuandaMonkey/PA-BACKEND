using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using System.Security.Claims;
using System.IdentityModel.Tokens.Jwt;
using PA_BACKEND.Data.Interface;
using PA_BACKEND.DTOs.Auth;
using PA_BACKEND.DTOs.Common;

namespace PA_BACKEND.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly IAuthRepository _authRepository;

        public AuthController(IAuthRepository authRepository)
        {
            _authRepository = authRepository;
        }

        #region registrar usuario (adoptante)
        [HttpPost("register")]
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

        #region probar autorizacion por roles (admin)
        [HttpPost("test-admin")]
        [Authorize(Roles = "ADMIN")]
        public IActionResult TestAdmin()
        {
            return Ok(new
            {
                exito = true,
                mensaje = "acceso permitido para rol admin"
            });
        }
        #endregion

        #region login usuario
        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] RequestLoginDTO requestLoginDTO)
        {
            try
            {
                if (requestLoginDTO == null)
                    return BadRequest(ResponseAPIHelper.Fail(SecureMessages.InvalidCredentials, ErrorCodes.ValidationError));
                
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

        #region cerrar sesión en todos los dispositivos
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

        #region cerrar sesión en este dispositivo
        [HttpPost("logout")]
        [Authorize]
        public async Task<IActionResult> Logout()
        {
            try
            {
                var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
                
                if (userIdClaim == null || !int.TryParse(userIdClaim.Value ?? "", out var userId))
                {
                    return Unauthorized(ResponseAPIHelper.Fail(SecureMessages.InvalidToken, ErrorCodes.TokenInvalid));
                }

                await _authRepository.RevokeAllUserSessionsAsync(userId);
                return Ok(ResponseAPIHelper.Success(SecureMessages.SessionRevoked));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail(SecureMessages.InternalServerError, ErrorCodes.InternalError));
            }
        }
        #endregion
    }
}
