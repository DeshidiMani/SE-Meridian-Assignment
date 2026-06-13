using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Models;

public sealed class AssessmentRunArtifacts
{
    public required EndpointCatalog Endpoints { get; init; }

    public required DatasetArtifact Layer1 { get; init; }

    public required DecryptionArtifact Layer2 { get; init; }

    public required Layer3Result Layer3 { get; init; }

    public required IReadOnlyList<Layer4Insight> Layer4Insights { get; init; }
}
