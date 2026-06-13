using System.Net;
using System.Text;
using System.Text.Json;
using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Models;

public sealed class ApiResponse
{
    public HttpStatusCode StatusCode { get; init; }

    public Dictionary<string, string> Headers { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    public byte[] BodyBytes { get; init; } = [];

    public string? ContentType { get; init; }

    public bool IsSuccessStatusCode => (int)StatusCode is >= 200 and < 300;

    public string BodyText => Encoding.UTF8.GetString(BodyBytes);

    public JsonDocument? TryReadJson()
    {
        if (BodyBytes.Length == 0)
        {
            return null;
        }

        try
        {
            return JsonDocument.Parse(BodyBytes);
        }
        catch
        {
            return null;
        }
    }

    public ApiErrorEnvelope? TryReadErrorEnvelope()
    {
        using var json = TryReadJson();
        if (json is null)
        {
            return null;
        }

        if (json.RootElement.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        if (!json.RootElement.TryGetProperty("error", out var errorProp))
        {
            return null;
        }

        var error = errorProp.GetString() ?? "Unknown API error";
        return new ApiErrorEnvelope(error, json.RootElement.Clone());
    }

    public RateLimitSnapshot GetRateLimitSnapshot()
    {
        int? limit = ReadIntHeader("RateLimit-Limit");
        int? remaining = ReadIntHeader("RateLimit-Remaining");

        DateTimeOffset? resetAt = null;
        if (Headers.TryGetValue("RateLimit-Reset", out var resetRaw) &&
            long.TryParse(resetRaw, out var resetSeconds))
        {
            resetAt = DateTimeOffset.FromUnixTimeSeconds(resetSeconds);
        }

        TimeSpan? retryAfter = null;
        if (Headers.TryGetValue("Retry-After", out var retryRaw) &&
            int.TryParse(retryRaw, out var retrySeconds))
        {
            retryAfter = TimeSpan.FromSeconds(retrySeconds);
        }

        return new RateLimitSnapshot(limit, remaining, resetAt, retryAfter);
    }

    private int? ReadIntHeader(string key)
    {
        if (!Headers.TryGetValue(key, out var value))
        {
            return null;
        }

        return int.TryParse(value, out var parsed) ? parsed : null;
    }
}
