using Vezha.BusinessApi.Services;
using Xunit;

namespace Vezha.UnitTests.Domain;

public class PasswordServiceTests
{
    [Fact]
    public void Hash_ReturnsNonEmptyString()
    {
        var hash = PasswordService.Hash("test_password");
        Assert.NotEmpty(hash);
    }

    [Fact]
    public void Verify_WithCorrectPassword_ReturnsTrue()
    {
        var password = "secure_password_123";
        var hash = PasswordService.Hash(password);
        Assert.True(PasswordService.Verify(password, hash));
    }

    [Fact]
    public void Verify_WithIncorrectPassword_ReturnsFalse()
    {
        var hash = PasswordService.Hash("correct_password");
        Assert.False(PasswordService.Verify("wrong_password", hash));
    }

    [Fact]
    public void Hash_ProducesDifferentHashesForSamePassword()
    {
        var hash1 = PasswordService.Hash("same_password");
        var hash2 = PasswordService.Hash("same_password");
        Assert.NotEqual(hash1, hash2);
    }

    [Fact]
    public void Verify_BothHashesValidateCorrectly()
    {
        var password = "test_password";
        var hash1 = PasswordService.Hash(password);
        var hash2 = PasswordService.Hash(password);
        Assert.True(PasswordService.Verify(password, hash1));
        Assert.True(PasswordService.Verify(password, hash2));
    }
}
