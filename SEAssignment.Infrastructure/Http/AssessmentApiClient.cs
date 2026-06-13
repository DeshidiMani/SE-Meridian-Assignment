using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SEAssignment.Application.Abstractions;
using SEAssignment.Application.Configuration;
using SEAssignment.Application.Models;
using SEAssignment.Domain.Models;

namespace SEAssignment.Infrastructure.Http;

public sealed class AssessmentApiClient : IAssessmentApiClient
{
    private readonly HttpClient _httpClient;
    private readonly AssessmentClientOptions _options;
    private readonly ILogger<AssessmentApiClient> _logger;

    public AssessmentApiClient(
        HttpClient httpClient,
        IOptions<AssessmentClientOptions> options,
        ILogger<AssessmentApiClient> logger)
    {
        _httpClient = httpClient;
        _options = options.Value;
        _logger = logger;

        if (_httpClient.BaseAddress is null)
        {
            if (!Uri.TryCreate(_options.BaseUrl, UriKind.Absolute, out var baseUri))
            {
                throw new InvalidOperationException("AssessmentApi:BaseUrl is invalid.");
            }

            _httpClient.BaseAddress = baseUri;
        }

        _httpClient.Timeout = TimeSpan.FromSeconds(_options.RequestTimeoutSeconds);
    }

    public async Task<ApiResponse> SendAsync(
        HttpMethod method,
        string relativePath,
        HttpContent? content,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        var path = NormalizePath(relativePath);
        var maxRetries = Math.Max(0, _options.MaxRetries);

        for (var attempt = 0; ; attempt++)
        {
            using var request = new HttpRequestMessage(method, path);

            if (content is not null)
            {
                request.Content = CloneContent(content);
            }

            if (authenticated)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.ApiKey);
            }

            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            try
            {
                using var response = await _httpClient.SendAsync(request, cancellationToken);
                var body = await response.Content.ReadAsByteArrayAsync(cancellationToken);
                var output = ToApiResponse(response, body);

                if (ShouldRetry(response.StatusCode, attempt, maxRetries, out var delay))
                {
                    _logger.LogWarning(
                        "Retrying {Method} {Path}. Attempt={Attempt}. Status={Status}. Delay={Delay}",
                        method,
                        path,
                        attempt + 1,
                        (int)response.StatusCode,
                        delay);

                    await Task.Delay(delay, cancellationToken);
                    continue;
                }

                return output;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && attempt < maxRetries)
            {
                var backoff = ComputeBackoff(attempt);
                _logger.LogWarning("Timeout while calling {Path}. Retrying in {Delay}.", path, backoff);
                await Task.Delay(backoff, cancellationToken);
            }
            catch (HttpRequestException ex) when (attempt < maxRetries)
            {
                var backoff = ComputeBackoff(attempt);
                _logger.LogWarning(ex, "Network failure calling {Path}. Retrying in {Delay}.", path, backoff);
                await Task.Delay(backoff, cancellationToken);
            }
        }
    }

    public async Task<IReadOnlyList<DiscoveryEndpointResult>> ProbeEndpointsAsync(
        IEnumerable<string> relativePaths,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        var output = new List<DiscoveryEndpointResult>();

        foreach (var path in relativePaths.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var getResponse = await SendAsync(HttpMethod.Get, path, null, authenticated, cancellationToken);
            output.Add(new DiscoveryEndpointResult(
                Path: path,
                Method: "GET",
                StatusCode: (int)getResponse.StatusCode,
                Authenticated: authenticated,
                Detail: getResponse.TryReadErrorEnvelope()?.Error));

            if ((int)getResponse.StatusCode is >= 200 and < 300)
            {
                continue;
            }

            var optionsResponse = await SendAsync(HttpMethod.Options, path, null, authenticated, cancellationToken);
            output.Add(new DiscoveryEndpointResult(
                Path: path,
                Method: "OPTIONS",
                StatusCode: (int)optionsResponse.StatusCode,
                Authenticated: authenticated,
                Detail: optionsResponse.TryReadErrorEnvelope()?.Error));
        }

        return output;
    }

    private static HttpContent CloneContent(HttpContent content)
    {
        var bytes = content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
        var clone = new ByteArrayContent(bytes);

        foreach (var header in content.Headers)
        {
            clone.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        return clone;
    }

    private static bool ShouldRetry(HttpStatusCode statusCode, int attempt, int maxRetries, out TimeSpan delay)
    {
        delay = TimeSpan.Zero;

        if (attempt >= maxRetries)
        {
            return false;
        }

        if (statusCode == HttpStatusCode.TooManyRequests)
        {
            delay = ComputeBackoff(attempt + 1);
            return true;
        }

        if ((int)statusCode >= 500)
        {
            delay = ComputeBackoff(attempt + 1);
            return true;
        }

        return false;
    }

    private static TimeSpan ComputeBackoff(int attempt)
    {
        var bounded = Math.Min(6, Math.Max(1, attempt + 1));
        return TimeSpan.FromSeconds(Math.Pow(2, bounded));
    }

    private static ApiResponse ToApiResponse(HttpResponseMessage response, byte[] body)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var header in response.Headers)
        {
            headers[header.Key] = string.Join(",", header.Value);
        }

        foreach (var header in response.Content.Headers)
        {
            headers[header.Key] = string.Join(",", header.Value);
        }

        return new ApiResponse
        {
            StatusCode = response.StatusCode,
            Headers = headers,
            BodyBytes = body,
            ContentType = response.Content.Headers.ContentType?.MediaType,
        };
    }

    private static string NormalizePath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            return "/";
        }

        if (Uri.TryCreate(relativePath, UriKind.Absolute, out var absolute))
        {
            return absolute.PathAndQuery;
        }

        return relativePath.StartsWith('/') ? relativePath : $"/{relativePath}";
    }
}
