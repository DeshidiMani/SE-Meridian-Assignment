namespace SEAssignment.Domain.Models;

public sealed record RateLimitSnapshot(
    int? Limit,
    int? Remaining,
    DateTimeOffset? ResetAt,
    TimeSpan? RetryAfter);
