using System.Text.Json.Serialization;

namespace PA_BACKEND.DTOs.Auth
{
    /// <summary>
    /// DTO para registro con campos encriptados.
    /// El frontend envía email, password, confirmPassword y phone encriptados.
    /// </summary>
    public class RequestCryptoRegisterDTO
    {
        [JsonPropertyName("firstName")]
        public string FirstName { get; set; } = string.Empty;

        [JsonPropertyName("lastName")]
        public string LastName { get; set; } = string.Empty;

        /// <summary>
        /// Email encriptado
        /// </summary>
        [JsonPropertyName("email")]
        public string EmailEncrypted { get; set; } = string.Empty;

        /// <summary>
        /// Password encriptado
        /// </summary>
        [JsonPropertyName("password")]
        public string PasswordEncrypted { get; set; } = string.Empty;

        /// <summary>
        /// ConfirmPassword encriptado
        /// </summary>
        [JsonPropertyName("confirmPassword")]
        public string ConfirmPasswordEncrypted { get; set; } = string.Empty;

        /// <summary>
        /// Teléfono encriptado (opcional)
        /// </summary>
        [JsonPropertyName("phone")]
        public string? PhoneEncrypted { get; set; }
    }
}
