using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using SEAssignment.Application.Abstractions;
using SEAssignment.Application.Models;
using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Services;

public sealed class Layer1Service
{
    private readonly IAssessmentApiClient _apiClient;
    private readonly ILogger<Layer1Service> _logger;

    public Layer1Service(IAssessmentApiClient apiClient, ILogger<Layer1Service> logger)
    {
        _apiClient = apiClient;
        _logger = logger;
    }

    public async Task<DatasetArtifact> ExecuteAsync(EndpointCatalog catalog, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(catalog.DatasetPath))
        {
            throw new InvalidOperationException("No dataset endpoint was discovered.");
        }

        var pageCount = 0;
        var combinedBuffer = new MemoryStream();
        var jsonPages = new List<string>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var nextPath = catalog.DatasetPath;

        using var sha256 = SHA256.Create();

        while (!string.IsNullOrWhiteSpace(nextPath))
        {
            if (!visited.Add(nextPath))
            {
                throw new InvalidOperationException($"Pagination loop detected at '{nextPath}'.");
            }

            var response = await _apiClient.SendAsync(
                HttpMethod.Get,
                nextPath,
                content: null,
                authenticated: true,
                cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                var error = response.TryReadErrorEnvelope()?.Error ?? response.BodyText;
                throw new InvalidOperationException($"Layer 1 fetch failed for '{nextPath}' ({(int)response.StatusCode}): {error}");
            }

            pageCount++;
            var body = response.BodyBytes;
            combinedBuffer.Write(body);
            sha256.TransformBlock(body, 0, body.Length, null, 0);

            var newline = new byte[] { (byte)'\n' };
            combinedBuffer.Write(newline);
            sha256.TransformBlock(newline, 0, newline.Length, null, 0);

            using var json = response.TryReadJson();
            if (json is not null)
            {
                jsonPages.Add(json.RootElement.GetRawText());
            }

            nextPath = TryGetNextPath(response, json, nextPath);
        }

        sha256.TransformFinalBlock([], 0, 0);

        var shaHex = Convert.ToHexStringLower(sha256.Hash ?? []);
        var bytes = combinedBuffer.ToArray();

        var combinedJsonText = jsonPages.Count > 0
            ? JsonSerializer.Serialize(jsonPages)
            : null;

        _logger.LogInformation("Layer 1 dataset fetched. Pages={PageCount}, Bytes={Bytes}, SHA256={Sha}", pageCount, bytes.Length, shaHex);

        return new DatasetArtifact(
            SourcePath: catalog.DatasetPath,
            CombinedBytes: bytes,
            Sha256Hex: shaHex,
            PageCount: pageCount,
            ByteCount: bytes.Length,
            CombinedJsonText: combinedJsonText);
    }

    private static string? TryGetNextPath(ApiResponse response, JsonDocument? json, string currentPath)
    {
        if (response.Headers.TryGetValue("Link", out var linkHeader))
        {
            var fromLink = ParseNextFromLinkHeader(linkHeader);
            if (!string.IsNullOrWhiteSpace(fromLink))
            {
                return fromLink;
            }
        }

        if (json is null || json.RootElement.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var root = json.RootElement;

        foreach (var key in new[] { "next", "next_page", "nextPage", "next_url", "nextUrl" })
        {
            if (root.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String)
            {
                var nextValue = value.GetString();
                if (!string.IsNullOrWhiteSpace(nextValue))
                {
                    return nextValue;
                }
            }
        }

        if (root.TryGetProperty("pagination", out var pagination) && pagination.ValueKind == JsonValueKind.Object)
        {
            foreach (var key in new[] { "next", "next_page", "nextPage", "next_url", "nextUrl" })
            {
                if (pagination.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String)
                {
                    var nextValue = value.GetString();
                    if (!string.IsNullOrWhiteSpace(nextValue))
                    {
                        return nextValue;
                    }
                }
            }
        }

        if (root.TryGetProperty("has_more", out var hasMore)
            && hasMore.ValueKind == JsonValueKind.True
            && root.TryGetProperty("cursor", out var cursor)
            && cursor.ValueKind == JsonValueKind.String)
        {
            var cursorText = cursor.GetString();
            if (!string.IsNullOrWhiteSpace(cursorText))
            {
                return AppendQuery(currentPath, "cursor", cursorText);
            }
        }

        // Some payloads are page-based rather than cursor-based.
        if (root.TryGetProperty("has_more", out hasMore)
            && hasMore.ValueKind == JsonValueKind.True
            && root.TryGetProperty("page", out var page)
            && page.ValueKind == JsonValueKind.Number
            && page.TryGetInt32(out var pageNumber))
        {
            return SetOrAppendQuery(currentPath, "page", (pageNumber + 1).ToString());
        }

        return null;
    }

    private static string? ParseNextFromLinkHeader(string value)
    {
        var parts = value.Split(',');
        foreach (var part in parts)
        {
            var trimmed = part.Trim();
            if (!trimmed.Contains("rel=\"next\"", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var start = trimmed.IndexOf('<');
            var end = trimmed.IndexOf('>');
            if (start >= 0 && end > start)
            {
                return trimmed.Substring(start + 1, end - start - 1);
            }
        }

        return null;
    }

    private static string AppendQuery(string path, string key, string value)
    {
        var separator = path.Contains('?') ? "&" : "?";
        return $"{path}{separator}{key}={Uri.EscapeDataString(value)}";
    }

    private static string SetOrAppendQuery(string path, string key, string value)
    {
        var basePath = path;
        var existingQuery = string.Empty;

        var queryIndex = path.IndexOf('?');
        if (queryIndex >= 0)
        {
            basePath = path[..queryIndex];
            existingQuery = path[(queryIndex + 1)..];
        }

        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(existingQuery))
        {
            foreach (var part in existingQuery.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var idx = part.IndexOf('=');
                if (idx > 0)
                {
                    var k = Uri.UnescapeDataString(part[..idx]);
                    var v = Uri.UnescapeDataString(part[(idx + 1)..]);
                    query[k] = v;
                }
            }
        }

        query[key] = value;

        var built = string.Join("&", query.Select(kvp => $"{Uri.EscapeDataString(kvp.Key)}={Uri.EscapeDataString(kvp.Value)}"));
        return $"{basePath}?{built}";
    }
}
