using System.Net.Http;
using SEAssignment.Application.Models;
using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Abstractions;

public interface IAssessmentApiClient
{
    Task<ApiResponse> SendAsync(
        HttpMethod method,
        string relativePath,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<DiscoveryEndpointResult>> ProbeEndpointsAsync(
        IEnumerable<string> relativePaths,
        bool authenticated,
        CancellationToken cancellationToken);
}
