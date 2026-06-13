namespace SEAssignment.Domain.Models;

public sealed record AssessmentClockStatus(
    TimeSpan? Remaining,
    DateTimeOffset? ExpiresAt,
    string RawPayload);
