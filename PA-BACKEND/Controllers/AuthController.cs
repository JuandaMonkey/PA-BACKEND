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
                return Ok(ResponseAPIHelper.SuccessResult(result));
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (InvalidOperationException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail("Error al procesar el registro. Por favor, intente nuevamente."));
            }
        }
        #endregion

        #region login usuario
        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] RequestLoginDTO requestLoginDTO)
        {
            try
            {
                // Log temporal para debugging
                Console.WriteLine($"Login attempt for email: {requestLoginDTO?.Email}");
                
                var result = await _authRepository.LoginUserAsync(requestLoginDTO!);
                return Ok(ResponseAPIHelper.SuccessResult(result));
            }
            catch (ArgumentException ex)
            {
                Console.WriteLine($"ArgumentException: {ex.Message}");
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (InvalidOperationException ex)
            {
                Console.WriteLine($"InvalidOperationException: {ex.Message}");
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (Exception ex)
            {
                Console.WriteLine($"General Exception: {ex.Message}");
                return StatusCode(500, ResponseAPIHelper.Fail("Error al procesar el inicio de sesión. Por favor, intente nuevamente."));
            }
        }
        #endregion

        #region refresh token
        [HttpPost("refresh")]
        public async Task<IActionResult> RefreshToken([FromBody] RequestRefreshTokenDTO requestRefreshTokenDTO)
        {
            try
            {
                var result = await _authRepository.RefreshTokenAsync(requestRefreshTokenDTO.RefreshToken);
                return Ok(ResponseAPIHelper.SuccessResult(result));
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (InvalidOperationException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail("Error al refrescar credenciales. Por favor, inicie sesión nuevamente."));
            }
        }
        #endregion

        #region logout
        [HttpPost("logout-all")]
        [Authorize]
        public async Task<IActionResult> LogoutAllDevices()
        {
            try
            {
                var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
                
                if (userIdClaim == null || !int.TryParse(userIdClaim.Value ?? "", out var userId))
                {
                    return Unauthorized(ResponseAPIHelper.Fail("Token inválido o expirado", "INVALID_TOKEN"));
                }

                await _authRepository.RevokeAllUserSessionsAsync(userId);
                return Ok(ResponseAPIHelper.Success("Sesión cerrada en todos los dispositivos exitosamente"));
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (InvalidOperationException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail("Error al cerrar sesiones. Por favor, intente nuevamente."));
            }
        }

        [HttpPost("logout")]
        [Authorize]
        public async Task<IActionResult> Logout()
        {
            try
            {
                var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
                if (userIdClaim == null || !int.TryParse(userIdClaim.Value, out var userId))
                    return Unauthorized(ResponseAPIHelper.Fail("Token inválido o expirado", "INVALID_TOKEN"));

                await _authRepository.RevokeAllUserSessionsAsync(userId);
                return Ok(ResponseAPIHelper.Success("Sesión cerrada exitosamente"));
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (InvalidOperationException ex)
            {
                return BadRequest(ResponseAPIHelper.Fail(ex.Message));
            }
            catch (Exception)
            {
                return StatusCode(500, ResponseAPIHelper.Fail("Error al cerrar sesión. Por favor, intente nuevamente."));
            }
        }
        #endregion
    }
}
