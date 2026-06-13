using SEAssignment.Application.Models;
using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Abstractions;

public interface IAssessmentWorkflowService
{
    Task<bool> CheckHealthAsync(CancellationToken cancellationToken);

    Task<EndpointCatalog> DiscoverEndpointsAsync(CancellationToken cancellationToken);

    Task<AssessmentClockStatus?> GetClockStatusAsync(EndpointCatalog catalog, CancellationToken cancellationToken);

    Task<DatasetArtifact> SolveLayer1Async(EndpointCatalog catalog, CancellationToken cancellationToken);

    Task<DecryptionArtifact> SolveLayer2Async(
        EndpointCatalog catalog,
        DatasetArtifact dataset,
        CancellationToken cancellationToken);

    Task<Layer3Result> SolveLayer3Async(DecryptionArtifact decrypted, CancellationToken cancellationToken);

    Task<IReadOnlyList<Layer4Insight>> SolveLayer4Async(DecryptionArtifact decrypted, CancellationToken cancellationToken);

    Task<ApiResponse> SubmitAsync(AssessmentSubmission submission, EndpointCatalog catalog, CancellationToken cancellationToken);

    Task<AssessmentRunArtifacts> RunAllAsync(CancellationToken cancellationToken);
}
