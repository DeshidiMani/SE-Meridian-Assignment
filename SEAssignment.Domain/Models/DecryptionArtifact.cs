namespace SEAssignment.Domain.Models;

public sealed record DecryptionArtifact(
    string Algorithm,
    string? KeySourcePath,
    byte[] DecryptedBytes,
    string Utf8Text);
