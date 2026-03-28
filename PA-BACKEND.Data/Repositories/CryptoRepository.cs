using System.Buffers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using PA_BACKEND.Data.Interface;

namespace PA_BACKEND.Data.Repositories
{
    public class CryptoRepository : ICryptoRepository
    {
        private readonly byte[] _key;
        private readonly ILogger<CryptoRepository> _logger;

        public CryptoRepository(IConfiguration configuration, ILogger<CryptoRepository> logger)
        {
            _logger = logger;
            var keyHex = configuration["Encryption:Key"]
                ?? throw new InvalidOperationException("Encryption key not configured");

            if (keyHex.Length != 32)
                throw new InvalidOperationException("Encryption key must be 32 hex characters (16 bytes)");

            _key = Convert.FromHexString(keyHex);
            _logger.LogInformation("CryptoRepository initialized with key length: {KeyLength}", _key.Length);
        }

        public string Decrypt(string encryptedBase64)
        {
            if (string.IsNullOrEmpty(encryptedBase64))
                return encryptedBase64;

            try
            {
                _logger.LogDebug("Decrypting input length: {Length}", encryptedBase64.Length);
                
                var encryptedBytes = Convert.FromBase64String(encryptedBase64);
                _logger.LogDebug("Base64 decoded length: {Length}", encryptedBytes.Length);

                if (encryptedBytes.Length < 28)
                    throw new CryptographicException($"Invalid encrypted data: too short ({encryptedBytes.Length} bytes)");

                var iv = encryptedBytes.AsSpan(0, 12);
                var tag = encryptedBytes.AsSpan(encryptedBytes.Length - 16, 16);
                var ciphertext = encryptedBytes.AsSpan(12, encryptedBytes.Length - 28);

                _logger.LogDebug("IV: {IVLength}, Ciphertext: {CipherLength}, Tag: {TagLength}", 12, ciphertext.Length, 16);

                var plaintextBuffer = ArrayPool<byte>.Shared.Rent(ciphertext.Length);
                try
                {
                    using var aes = new AesGcm(_key, 16);
                    aes.Decrypt(iv, ciphertext, tag, plaintextBuffer.AsSpan(0, ciphertext.Length));
                    var result = Encoding.UTF8.GetString(plaintextBuffer, 0, ciphertext.Length);
                    _logger.LogDebug("Decrypted successfully");
                    return result;
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(plaintextBuffer, true);
                }
            }
            catch (FormatException ex)
            {
                _logger.LogError(ex, "Invalid base64 format: {Input}", encryptedBase64);
                throw new CryptographicException("Invalid base64 format", ex);
            }
            catch (CryptographicException ex)
            {
                _logger.LogError(ex, "Decryption failed for input: {Input}", encryptedBase64);
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error during decryption: {Input}", encryptedBase64);
                throw;
            }
        }

        public T DecryptFields<T>(T obj, string[] fields) where T : class
        {
            if (obj == null || fields == null || fields.Length == 0)
                return obj;

            var type = typeof(T);

            foreach (var fieldName in fields)
            {
                var property = type.GetProperty(fieldName,
                    BindingFlags.IgnoreCase | BindingFlags.Public | BindingFlags.Instance);

                if (property == null || property.PropertyType != typeof(string))
                    continue;

                var currentValue = property.GetValue(obj) as string;
                if (!string.IsNullOrEmpty(currentValue))
                {
                    var decryptedValue = Decrypt(currentValue);
                    property.SetValue(obj, decryptedValue);
                }
            }

            return obj;
        }

        public void ValidateTimestamp(string timestamp, int maxMinutes = 5)
        {
            if (string.IsNullOrEmpty(timestamp))
                throw new InvalidOperationException("Timestamp missing for anti-replay validation");

            if (!DateTime.TryParse(timestamp, out var requestTime))
                throw new InvalidOperationException("Invalid timestamp format");

            var now = DateTime.UtcNow;
            var diff = now - requestTime.ToUniversalTime();

            if (diff.TotalMinutes > maxMinutes)
                throw new InvalidOperationException($"Request expired. Timestamp is {diff.TotalMinutes:F1} minutes old.");

            if (diff.TotalMinutes < -1)
                throw new InvalidOperationException("Invalid timestamp: request from the future");

            _logger.LogDebug("Timestamp validated: {Diff:F1} minutes old", diff.TotalMinutes);
        }
    }
}
