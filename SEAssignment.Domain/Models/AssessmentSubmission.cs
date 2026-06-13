namespace SEAssignment.Domain.Models;

public sealed record AssessmentSubmission(string Type, string Value, string? Notes = null);
