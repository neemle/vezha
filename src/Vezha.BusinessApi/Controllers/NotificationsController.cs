using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Vezha.BusinessApi.Dtos;
using Vezha.Domain.Entities;
using Vezha.Domain.Enums;
using Vezha.Domain.Interfaces;

namespace Vezha.BusinessApi.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class NotificationsController : ControllerBase
{
    private readonly IBusinessDbContext _db;

    public NotificationsController(IBusinessDbContext db)
    {
        _db = db;
    }

    private Guid GetUserId() => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    [HttpGet("channels")]
    public async Task<ActionResult<List<NotificationChannelResponse>>> GetChannels(CancellationToken ct)
    {
        var userId = GetUserId();
        var channels = await _db.NotificationChannels
            .Where(c => c.UserId == userId)
            .Select(c => new NotificationChannelResponse(c.Id, c.UserId, c.Type.ToString(), c.ConfigJson, c.DisplayName, c.Verified))
            .ToListAsync(ct);

        return Ok(channels);
    }

    [HttpPost("channels")]
    public async Task<ActionResult<NotificationChannelResponse>> CreateChannel([FromBody] CreateNotificationChannelRequest request, CancellationToken ct)
    {
        if (!Enum.TryParse<NotificationChannelType>(request.Type, true, out var type))
            return BadRequest(new { error = "Invalid channel type" });

        var userId = GetUserId();
        var channel = new NotificationChannel
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Type = type,
            ConfigJson = request.ConfigJson,
            Verified = type == NotificationChannelType.Email
        };

        _db.NotificationChannels.Add(channel);
        await _db.SaveChangesAsync(ct);

        return Ok(new NotificationChannelResponse(channel.Id, channel.UserId, channel.Type.ToString(), channel.ConfigJson, channel.DisplayName, channel.Verified));
    }

    [HttpPut("channels/{id:guid}/display-name")]
    public async Task<ActionResult<NotificationChannelResponse>> UpdateDisplayName(
        Guid id, [FromBody] UpdateChannelDisplayNameRequest request, CancellationToken ct)
    {
        var userId = GetUserId();
        var channel = await _db.NotificationChannels
            .FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId, ct);
        if (channel is null) return NotFound();

        channel.DisplayName = request.DisplayName;
        await _db.SaveChangesAsync(ct);

        return Ok(new NotificationChannelResponse(
            channel.Id, channel.UserId, channel.Type.ToString(),
            channel.ConfigJson, channel.DisplayName, channel.Verified));
    }

    [HttpDelete("channels/{id:guid}")]
    public async Task<IActionResult> DeleteChannel(Guid id, CancellationToken ct)
    {
        var userId = GetUserId();
        var channel = await _db.NotificationChannels.FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId, ct);
        if (channel is null) return NotFound();

        _db.NotificationChannels.Remove(channel);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    [HttpPost("telegram/link")]
    public async Task<ActionResult<TelegramLinkResponse>> GenerateTelegramLink(CancellationToken ct)
    {
        var userId = GetUserId();
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

        var linkToken = new TelegramLinkToken
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            Token = token,
            ExpiresAt = DateTime.UtcNow.AddMinutes(10)
        };

        _db.TelegramLinkTokens.Add(linkToken);
        await _db.SaveChangesAsync(ct);

        return Ok(new TelegramLinkResponse(token, linkToken.ExpiresAt));
    }
}
