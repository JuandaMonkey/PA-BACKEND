using System.Text.Json.Serialization;

namespace PA_BACKEND.DTOs.Common
{
    public class GatewayRequestDTO
    {
        /// <summary>
        /// Identificador del endpoint a invocar (ej: "auth_login", "auth_register")
        /// </summary>
        [JsonPropertyName("endpoint")]
        public string Endpoint { get; set; } = string.Empty;

        /// <summary>
        /// Timestamp encriptado para validación anti-replay (exp)
        /// </summary>
        [JsonPropertyName("exp")]
        public string? Exp { get; set; }

        /// <summary>
        /// Token de autorización (para endpoints protegidos, opcional si se envía en header)
        /// </summary>
        [JsonPropertyName("token")]
        public string? Token { get; set; }

        /// <summary>
        /// Datos específicos del endpoint (estructura varía según el endpoint)
        /// </summary>
        [JsonPropertyName("data")]
        public System.Text.Json.JsonElement Data { get; set; }
    }
}
