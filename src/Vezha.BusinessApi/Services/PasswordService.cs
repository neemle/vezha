using System.Security.Cryptography;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;

namespace Vezha.BusinessApi.Services;

public static class PasswordService
{
    public static string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = KeyDerivation.Pbkdf2(password, salt, KeyDerivationPrf.HMACSHA256, 100000, 32);
        var combined = new byte[49];
        combined[0] = 0x01;
        Buffer.BlockCopy(salt, 0, combined, 1, 16);
        Buffer.BlockCopy(hash, 0, combined, 17, 32);
        return Convert.ToBase64String(combined);
    }

    public static bool Verify(string password, string hashedPassword)
    {
        var combined = Convert.FromBase64String(hashedPassword);
        if (combined.Length != 49 || combined[0] != 0x01) return false;
        var salt = new byte[16];
        Buffer.BlockCopy(combined, 1, salt, 0, 16);
        var storedHash = new byte[32];
        Buffer.BlockCopy(combined, 17, storedHash, 0, 32);
        var hash = KeyDerivation.Pbkdf2(password, salt, KeyDerivationPrf.HMACSHA256, 100000, 32);
        return CryptographicOperations.FixedTimeEquals(hash, storedHash);
    }
}
