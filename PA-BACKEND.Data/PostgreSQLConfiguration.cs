using Microsoft.Extensions.Configuration;
using Npgsql;
using Microsoft.Extensions.Logging;

namespace PA_BACKEND.Data
{
    #region PostgreSQLConnection
    public class PostgreSQLConnection
    {
        public PostgreSQLConnection(string connectionString) => ConnectionString = connectionString;
        public string ConnectionString { get; set; }   
    }
    #endregion

    #region PostgreSQLConfiguration
    public class PostgreSQLConfiguration
    {
        private readonly string _connectionString;
        private readonly ILogger<PostgreSQLConfiguration> _logger;

        public PostgreSQLConfiguration(IConfiguration configuration, ILogger<PostgreSQLConfiguration> logger)
        {
            _logger = logger;
            
            // Leer directamente las variables de entorno del launchSettings.json
            var connectionString = configuration["CONNECTION_STRING"];
            
            if (!string.IsNullOrEmpty(connectionString))
            {
                _connectionString = connectionString;
                _logger.LogInformation("Usando CONNECTION_STRING del launchSettings.json: {ConnectionString}", connectionString);
            }
            else
            {
                throw new InvalidOperationException("No se pudo obtener CONNECTION_STRING del launchSettings.json");
            }
        }

        public NpgsqlConnection GetConnection()
        {
            _logger.LogInformation("Creando conexión a PostgreSQL...");
            return new NpgsqlConnection(_connectionString);
        }
    }
    #endregion
}
