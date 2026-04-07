using Npgsql;
using PA_BACKEND.Model;

namespace PA_BACKEND.Data
{
    public class UsuarioService
    {
        private readonly PostgreSQLConfiguration _config;

        public UsuarioService(PostgreSQLConfiguration config)
        {
            _config = config;
        }

        // 🔹 GET TODOS
        public async Task<List<Usuario>> GetUsuarios()
        {
            var lista = new List<Usuario>();

            using var conn = _config.GetConnection();
            await conn.OpenAsync();

            var cmd = new NpgsqlCommand("SELECT * FROM usuarios", conn);
            var reader = await cmd.ExecuteReaderAsync();

            while (await reader.ReadAsync())
            {
                lista.Add(new Usuario
                {
                    Id = reader.GetInt32(0),
                    Nombres = reader.GetString(1),
                    Apellidos = reader.GetString(2),
                    Email = reader.GetString(3),
                    Password = reader.GetString(4)
                });
            }

            return lista;
        }

        // 🔹 INSERT
        public async Task CrearUsuario(Usuario usuario)
        {
            using var conn = _config.GetConnection();
            await conn.OpenAsync();

            var cmd = new NpgsqlCommand(
                "INSERT INTO usuarios (nombres, apellidos, email, password) VALUES (@n, @a, @e, @p)", conn);

            cmd.Parameters.AddWithValue("@n", usuario.Nombres);
            cmd.Parameters.AddWithValue("@a", usuario.Apellidos);
            cmd.Parameters.AddWithValue("@e", usuario.Email);
            cmd.Parameters.AddWithValue("@p", usuario.Password);

            await cmd.ExecuteNonQueryAsync();
        }

        // 🔹 UPDATE
        public async Task ActualizarUsuario(Usuario usuario)
        {
            using var conn = _config.GetConnection();
            await conn.OpenAsync();

            var cmd = new NpgsqlCommand(
                "UPDATE usuarios SET nombres=@n, apellidos=@a, email=@e, password=@p WHERE id=@id", conn);

            cmd.Parameters.AddWithValue("@id", usuario.Id);
            cmd.Parameters.AddWithValue("@n", usuario.Nombres);
            cmd.Parameters.AddWithValue("@a", usuario.Apellidos);
            cmd.Parameters.AddWithValue("@e", usuario.Email);
            cmd.Parameters.AddWithValue("@p", usuario.Password);

            await cmd.ExecuteNonQueryAsync();
        }

        // 🔹 DELETE
        public async Task EliminarUsuario(int id)
        {
            using var conn = _config.GetConnection();
            await conn.OpenAsync();

            var cmd = new NpgsqlCommand("DELETE FROM usuarios WHERE id=@id", conn);
            cmd.Parameters.AddWithValue("@id", id);

            await cmd.ExecuteNonQueryAsync();
        }
    }
}