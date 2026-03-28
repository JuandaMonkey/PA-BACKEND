using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using PA_BACKEND.Data.Interface;
using PA_BACKEND.DTOs.Auth;
using PA_BACKEND.DTOs.Common;

namespace PA_BACKEND.Controllers
{
    /// <summary>
    /// gateway unificado para todas las operaciones encriptadas.
    /// todos los requests del frontend pasan por aquí.
    /// </summary>
    [ApiController]
    [Route("api/[controller]")]
    public class GatewayController : ControllerBase
    {
        private readonly IGatewayRepository _gatewayRepository;
        private readonly ICryptoRepository _cryptoRepository;
        private readonly ILogger<GatewayController> _logger;

        public GatewayController(
            IGatewayRepository gatewayRepository,
            ICryptoRepository cryptoRepository,
            ILogger<GatewayController> logger)
        {
            _gatewayRepository = gatewayRepository;
            _cryptoRepository = cryptoRepository;
            _logger = logger;
        }

        /// <summary>
        /// endpoint único del gateway.
        /// recibe todas las peticiones encriptadas y las enruta al servicio correspondiente.
        /// </summary>
        [HttpPost]
        public async Task<IActionResult> Process([FromBody] GatewayRequestDTO request)
        {
            try
            {
                // 1. validar estructura del request
                if (request == null || string.IsNullOrWhiteSpace(request.Endpoint))
                {
                    return BadRequest(ResponseAPIHelper.Fail(
                        "Endpoint es requerido", 
                        ErrorCodes.ValidationError));
                }

                // 2. validar que el endpoint esté registrado
                var route = GatewayRoutes.GetRoute(request.Endpoint);
                if (route == null)
                {
                    _logger.LogWarning("[Gateway] Unknown endpoint: {Endpoint}", request.Endpoint);
                    return BadRequest(ResponseAPIHelper.Fail(
                        $"Endpoint desconocido: {request.Endpoint}", 
                        ErrorCodes.ValidationError));
                }

                // 3. validar timestamp anti-replay (siempre requerido)
                if (string.IsNullOrEmpty(request.Exp))
                {
                    return BadRequest(ResponseAPIHelper.Fail(
                        "Timestamp (exp) es requerido para seguridad anti-replay", 
                        ErrorCodes.ValidationError));
                }

                var expDecrypted = _cryptoRepository.Decrypt(request.Exp);
                _cryptoRepository.ValidateTimestamp(expDecrypted, maxMinutes: 5);

                // 4. verificar autorización si el endpoint lo requiere
                if (route.RequiresAuth)
                {
                    var authResult = ValidateAuthorization();
                    if (authResult != null) return authResult;
                }

                // 5. enrutar al handler correspondiente
                return await RouteRequest(request, route);
            }
            catch (ArgumentException ex)
            {
                _logger.LogWarning(ex, "[Gateway] Validation error");
                return BadRequest(ResponseAPIHelper.Fail(ex.Message, ErrorCodes.ValidationError));
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogWarning(ex, "[Gateway] Business logic error");
                return BadRequest(ResponseAPIHelper.Fail(ex.Message, ErrorCodes.AuthenticationFailed));
            }
            catch (CryptographicException ex)
            {
                _logger.LogError(ex, "[Gateway] Decryption error");
                return BadRequest(ResponseAPIHelper.Fail(
                    "Error de desencriptación: " + ex.Message, 
                    ErrorCodes.AuthenticationFailed));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[Gateway] Unexpected error");
                return StatusCode(500, ResponseAPIHelper.Fail(
                    SecureMessages.InternalServerError, 
                    ErrorCodes.InternalError));
            }
        }

        /// <summary>
        /// valida el header de autorización y extrae el userId
        /// </summary>
        private IActionResult? ValidateAuthorization()
        {
            var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
            
            if (userIdClaim == null || !int.TryParse(userIdClaim.Value, out _))
            {
                _logger.LogWarning("[Gateway] Unauthorized request - invalid or missing token");
                return Unauthorized(ResponseAPIHelper.Fail(
                    SecureMessages.InvalidToken, 
                    ErrorCodes.TokenInvalid));
            }

            return null; // autorización válida
        }

        /// <summary>
        /// enruta el request al handler específico según el endpoint
        /// </summary>
        private async Task<IActionResult> RouteRequest(GatewayRequestDTO request, GatewayRoutes.RouteDefinition route)
        {
            _logger.LogInformation("[Gateway] Routing to {RouteName} ({Key})", route.Name, route.Key);

            switch (route.Key.ToLower())
            {
                case "auth_login":
                    return await HandleAuthLogin(request.Data);
                    
                case "auth_register":
                    return await HandleAuthRegister(request.Data);
                    
                case "auth_refresh":
                    return await HandleAuthRefresh(request.Data);
                    
                case "auth_logout":
                    return await HandleAuthLogout(request.Data);
                    
                case "auth_logout_all":
                    return await HandleAuthLogoutAll();
                    
                default:
                    _logger.LogError("[Gateway] Unhandled route: {Key}", route.Key);
                    return StatusCode(500, ResponseAPIHelper.Fail(
                        "Configuración de ruta incompleta", 
                        ErrorCodes.InternalError));
            }
        }

        #region Handlers específicos
        private async Task<IActionResult> HandleAuthLogin(JsonElement data)
        {
            var emailEncrypted = data.GetProperty("email").GetString();
            var passwordEncrypted = data.GetProperty("password").GetString();

            if (string.IsNullOrEmpty(emailEncrypted) || string.IsNullOrEmpty(passwordEncrypted))
            {
                return BadRequest(ResponseAPIHelper.Fail(
                    "Email y password son requeridos", 
                    ErrorCodes.ValidationError));
            }

            var result = await _gatewayService.AuthLoginAsync(emailEncrypted, passwordEncrypted);
            return Ok(ResponseAPIHelper.SuccessResult(result, SecureMessages.LoginSuccess));
        }

        private async Task<IActionResult> HandleAuthRegister(JsonElement data)
        {
            var cryptoDto = JsonSerializer.Deserialize<RequestCryptoRegisterDTO>(data);
            if (cryptoDto == null)
            {
                return BadRequest(ResponseAPIHelper.Fail(
                    "Datos de registro inválidos", 
                    ErrorCodes.ValidationError));
            }

            var result = await _gatewayService.AuthRegisterAsync(cryptoDto);
            return Ok(ResponseAPIHelper.SuccessResult(result, SecureMessages.RegistrationSuccess));
        }

        private async Task<IActionResult> HandleAuthRefresh(JsonElement data)
        {
            var refreshTokenEncrypted = data.GetProperty("refreshToken").GetString();
            
            if (string.IsNullOrEmpty(refreshTokenEncrypted))
            {
                return BadRequest(ResponseAPIHelper.Fail(
                    "Refresh token es requerido", 
                    ErrorCodes.ValidationError));
            }

            var result = await _gatewayService.AuthRefreshAsync(refreshTokenEncrypted);
            return Ok(ResponseAPIHelper.SuccessResult(result, SecureMessages.RefreshSuccess));
        }

        private async Task<IActionResult> HandleAuthLogout(JsonElement data)
        {
            var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
            var userId = int.Parse(userIdClaim!.Value);
            
            // extraer access token del header authorization (sin encriptar)
            var accessToken = Request.Headers["Authorization"].ToString().Replace("Bearer ", "");
            
            if (string.IsNullOrEmpty(accessToken))
            {
                return BadRequest(ResponseAPIHelper.Fail(
                    "Access token es requerido en el header Authorization", 
                    ErrorCodes.ValidationError));
            }
            
            await _gatewayService.AuthLogoutAsync(userId, accessToken);
            return Ok(ResponseAPIHelper.Success(SecureMessages.SessionRevoked));
        }

        private async Task<IActionResult> HandleAuthLogoutAll()
        {
            var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
            var userId = int.Parse(userIdClaim!.Value);
            
            await _gatewayService.AuthLogoutAllAsync(userId);
            return Ok(ResponseAPIHelper.Success(SecureMessages.SessionRevokedAll));
        }
        #endregion
    }
}
