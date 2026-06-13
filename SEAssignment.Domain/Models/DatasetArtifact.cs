namespace SEAssignment.Domain.Models;

public sealed record DatasetArtifact(
    string SourcePath,
    byte[] CombinedBytes,
    string Sha256Hex,
    int PageCount,
    int ByteCount,
    string? CombinedJsonText);
