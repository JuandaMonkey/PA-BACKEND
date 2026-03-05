namespace PA_BACKEND.Data.Interface
{
    public interface ITokenRepository
    {
        // método para generar un token de acceso con el nombre del rol
        string GenerateAccessToken(int userId, string roleName);
        string GenerateAccessToken(int userId, string roleName, string tokenId);

        // método para generar refresh token
        string GenerateRefreshToken();

        // método para extraer tokenId del refresh token
        string ExtractTokenId(string refreshToken);

        // método para extraer randomValue del refresh token
        string ExtractRandomValue(string refreshToken);
    }
}