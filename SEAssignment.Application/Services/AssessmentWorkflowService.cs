using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using SEAssignment.Application.Abstractions;
using SEAssignment.Application.Models;
using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Services;

public sealed class AssessmentWorkflowService : IAssessmentWorkflowService
{
    private static readonly string[] DiscoveryPaths =
    [
        "/api/v1/health",
        "/api/v1/stats",
        "/api/v1/dataset",
        "/api/v1/submit",
        "/api/v1/challenges",
        "/api/v1/key",
        "/api/v1/keys",
        "/api/v1/decryption-key",
    ];

    private readonly IAssessmentApiClient _apiClient;
    private readonly Layer1Service _layer1Service;
    private readonly Layer2Service _layer2Service;
    private readonly Layer3Service _layer3Service;
    private readonly Layer4Service _layer4Service;
    private readonly ILogger<AssessmentWorkflowService> _logger;

    public AssessmentWorkflowService(
        IAssessmentApiClient apiClient,
        Layer1Service layer1Service,
        Layer2Service layer2Service,
        Layer3Service layer3Service,
        Layer4Service layer4Service,
        ILogger<AssessmentWorkflowService> logger)
    {
        _apiClient = apiClient;
        _layer1Service = layer1Service;
        _layer2Service = layer2Service;
        _layer3Service = layer3Service;
        _layer4Service = layer4Service;
        _logger = logger;
    }

    public async Task<bool> CheckHealthAsync(CancellationToken cancellationToken)
    {
        var response = await _apiClient.SendAsync(
            HttpMethod.Get,
            "/api/v1/health",
            content: null,
            authenticated: false,
            cancellationToken);

        return response.IsSuccessStatusCode;
    }

    public async Task<EndpointCatalog> DiscoverEndpointsAsync(CancellationToken cancellationToken)
    {
        var catalog = new EndpointCatalog();

        var probe = await _apiClient.ProbeEndpointsAsync(DiscoveryPaths, authenticated: true, cancellationToken);
        foreach (var result in probe.Where(x => x.Method == "GET" && x.IsSuccess))
        {
            catalog.SuccessfulPaths.Add(result.Path);
        }

        catalog.ClockPath = PickFirst(catalog.SuccessfulPaths, "/api/v1/stats", "/api/v1/time", "/api/v1/clock", "/api/v1/remaining");
        catalog.SubmissionPath = PickSubmitPath(probe);
        catalog.DatasetPath = PickFirst(catalog.SuccessfulPaths, "/api/v1/dataset", "/api/v1/data", "/api/v1/records", "/api/v1/payload", "/api/v1/layer1");
        catalog.DecryptionKeyPath = PickFirst(catalog.SuccessfulPaths, "/api/v1/decryption-key", "/api/v1/key", "/api/v1/keys", "/api/v1/layer2", "/api/v1/decrypt/key");

        if (catalog.SubmissionPath is null)
        {
            catalog.SubmissionPath = "/api/v1/submit";
        }

        _logger.LogInformation(
            "Endpoint discovery complete. submission={Submission}, dataset={Dataset}, key={Key}, clock={Clock}",
            catalog.SubmissionPath,
            catalog.DatasetPath,
            catalog.DecryptionKeyPath,
            catalog.ClockPath);

        return catalog;
    }

    public async Task<AssessmentClockStatus?> GetClockStatusAsync(EndpointCatalog catalog, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(catalog.ClockPath))
        {
            return null;
        }

        var response = await _apiClient.SendAsync(HttpMethod.Get, catalog.ClockPath, null, authenticated: true, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        var payload = response.BodyText;

        using var json = response.TryReadJson();
        if (json is null || json.RootElement.ValueKind != JsonValueKind.Object)
        {
            return new AssessmentClockStatus(null, null, payload);
        }

        var remainingSeconds = TryReadNumber(json.RootElement, "remaining_seconds", "remainingSeconds", "seconds_left", "time_left");
        var expiresAt = TryReadDate(json.RootElement, "expires_at", "expiresAt", "deadline");

        return new AssessmentClockStatus(
            Remaining: remainingSeconds.HasValue ? TimeSpan.FromSeconds(remainingSeconds.Value) : null,
            ExpiresAt: expiresAt,
            RawPayload: payload);
    }

    public Task<DatasetArtifact> SolveLayer1Async(EndpointCatalog catalog, CancellationToken cancellationToken)
        => _layer1Service.ExecuteAsync(catalog, cancellationToken);

    public Task<DecryptionArtifact> SolveLayer2Async(
        EndpointCatalog catalog,
        DatasetArtifact dataset,
        CancellationToken cancellationToken)
        => _layer2Service.ExecuteAsync(catalog, dataset, cancellationToken);

    public Task<Layer3Result> SolveLayer3Async(DecryptionArtifact decrypted, CancellationToken cancellationToken)
        => _layer3Service.ExecuteAsync(decrypted, cancellationToken);

    public Task<IReadOnlyList<Layer4Insight>> SolveLayer4Async(DecryptionArtifact decrypted, CancellationToken cancellationToken)
        => _layer4Service.ExecuteAsync(decrypted, cancellationToken);

    public async Task<ApiResponse> SubmitAsync(
        AssessmentSubmission submission,
        EndpointCatalog catalog,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(catalog.SubmissionPath))
        {
            throw new InvalidOperationException("No submission endpoint discovered.");
        }

        var payload = JsonContent.Create(new
        {
            type = submission.Type,
            value = submission.Value,
            notes = submission.Notes,
        });

        var response = await _apiClient.SendAsync(
            HttpMethod.Post,
            catalog.SubmissionPath,
            payload,
            authenticated: true,
            cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            var error = response.TryReadErrorEnvelope()?.Error ?? response.BodyText;
            throw new InvalidOperationException($"Submission failed ({(int)response.StatusCode}): {error}");
        }

        return response;
    }

    public async Task<AssessmentRunArtifacts> RunAllAsync(CancellationToken cancellationToken)
    {
        var catalog = await DiscoverEndpointsAsync(cancellationToken);
        var layer1 = await SolveLayer1Async(catalog, cancellationToken);
        var layer2 = await SolveLayer2Async(catalog, layer1, cancellationToken);
        var layer3 = await SolveLayer3Async(layer2, cancellationToken);
        var layer4 = await SolveLayer4Async(layer2, cancellationToken);

        return new AssessmentRunArtifacts
        {
            Endpoints = catalog,
            Layer1 = layer1,
            Layer2 = layer2,
            Layer3 = layer3,
            Layer4Insights = layer4,
        };
    }

    private static string? PickFirst(IReadOnlyCollection<string> values, params string[] candidates)
    {
        return candidates.FirstOrDefault(candidate => values.Contains(candidate, StringComparer.OrdinalIgnoreCase));
    }

    private static string? PickSubmitPath(IReadOnlyList<DiscoveryEndpointResult> probe)
    {
        // Submit route often returns 405 on GET with Allow: POST, which still means the endpoint exists.
        var getResults = probe.Where(x => x.Method == "GET").ToList();

        var postOnly = getResults.FirstOrDefault(x =>
            x.Path.Equals("/api/v1/submit", StringComparison.OrdinalIgnoreCase)
            && x.StatusCode == (int)HttpStatusCode.MethodNotAllowed);

        if (postOnly is not null)
        {
            return postOnly.Path;
        }

        var success = getResults.FirstOrDefault(x =>
            x.Path is "/api/v1/submissions" or "/api/v1/submission" or "/api/v1/submit" or "/api/v1/answer"
            && x.IsSuccess);

        return success?.Path;
    }

    private static long? TryReadNumber(JsonElement element, params string[] keys)
    {
        foreach (var key in keys)
        {
            if (!element.TryGetProperty(key, out var value))
            {
                continue;
            }

            if (value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var numeric))
            {
                return numeric;
            }

            if (value.ValueKind == JsonValueKind.String && long.TryParse(value.GetString(), out numeric))
            {
                return numeric;
            }
        }

        return null;
    }

    private static DateTimeOffset? TryReadDate(JsonElement element, params string[] keys)
    {
        foreach (var key in keys)
        {
            if (!element.TryGetProperty(key, out var value) || value.ValueKind != JsonValueKind.String)
            {
                continue;
            }

            if (DateTimeOffset.TryParse(value.GetString(), out var parsed))
            {
                return parsed;
            }
        }

        return null;
    }
}
