namespace SEAssignment.Application.Models;

public sealed class EndpointCatalog
{
    public string? ClockPath { get; set; }

    public string? SubmissionPath { get; set; }

    public string? DatasetPath { get; set; }

    public string? DecryptionKeyPath { get; set; }

    public List<string> SuccessfulPaths { get; } = [];
}
