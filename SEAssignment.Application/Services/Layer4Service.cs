using System.Text.Json;
using Microsoft.Extensions.Logging;
using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Services;

public sealed class Layer4Service
{
    private readonly ILogger<Layer4Service> _logger;

    public Layer4Service(ILogger<Layer4Service> logger)
    {
        _logger = logger;
    }

    public Task<IReadOnlyList<Layer4Insight>> ExecuteAsync(DecryptionArtifact decrypted, CancellationToken cancellationToken)
    {
        var insights = new List<Layer4Insight>();

        try
        {
            using var json = JsonDocument.Parse(decrypted.Utf8Text);
            var root = json.RootElement;

            if (root.ValueKind == JsonValueKind.Array)
            {
                insights.Add(new Layer4Insight("Total records", root.GetArrayLength().ToString()));

                var keyFrequency = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                var nullCount = 0;
                var totalFieldCount = 0;

                foreach (var item in root.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    foreach (var property in item.EnumerateObject())
                    {
                        totalFieldCount++;
                        if (property.Value.ValueKind == JsonValueKind.Null)
                        {
                            nullCount++;
                        }

                        keyFrequency.TryGetValue(property.Name, out var current);
                        keyFrequency[property.Name] = current + 1;
                    }
                }

                var topKeys = keyFrequency
                    .OrderByDescending(pair => pair.Value)
                    .Take(5)
                    .Select(pair => pair.Key)
                    .ToArray();

                if (topKeys.Length > 0)
                {
                    insights.Add(new Layer4Insight("Most common fields", string.Join(", ", topKeys)));
                }

                if (totalFieldCount > 0)
                {
                    var nullRatio = (double)nullCount / totalFieldCount;
                    insights.Add(new Layer4Insight("Null field ratio", $"{nullRatio:P2}"));
                }
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                var fieldCount = root.EnumerateObject().Count();
                insights.Add(new Layer4Insight("Top-level field count", fieldCount.ToString()));
                insights.Add(new Layer4Insight("Payload shape", "Single JSON object"));
            }
        }
        catch
        {
            var lines = decrypted.Utf8Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            insights.Add(new Layer4Insight("Line count", lines.Length.ToString()));
            insights.Add(new Layer4Insight("Character count", decrypted.Utf8Text.Length.ToString()));
        }

        var letterCount = decrypted.Utf8Text.Count(char.IsLetter);
        var digitCount = decrypted.Utf8Text.Count(char.IsDigit);
        insights.Add(new Layer4Insight("Letter vs digit density", $"letters={letterCount}, digits={digitCount}"));

        _logger.LogInformation("Layer 4 produced {Count} insights.", insights.Count);

        return Task.FromResult<IReadOnlyList<Layer4Insight>>(insights);
    }
}
