namespace SEAssignment.Domain.Models;

public sealed record Layer3Result(
    string BestGuess,
    IReadOnlyList<string> Candidates,
    string StrategySummary);
