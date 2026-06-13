using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using SEAssignment.Domain.Models;

namespace SEAssignment.Application.Services;

public sealed class Layer3Service
{
    private static readonly Regex MarkerRegex =
        new("(answer|secret|flag|code)\\W*[:=]?\\W*([A-Za-z]{3,40})", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex AlphaTokenRegex =
        new("^[A-Za-z]{3,40}$", RegexOptions.Compiled);

    private readonly ILogger<Layer3Service> _logger;

    public Layer3Service(ILogger<Layer3Service> logger)
    {
        _logger = logger;
    }

    public Task<Layer3Result> ExecuteAsync(DecryptionArtifact decrypted, CancellationToken cancellationToken)
    {
        var candidates = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var sourceStrings = new List<string>();

        foreach (Match match in MarkerRegex.Matches(decrypted.Utf8Text))
        {
            var candidate = match.Groups[2].Value;
            AddScore(candidates, candidate, 40);
        }

        TryCollectStringsFromJson(decrypted.Utf8Text, sourceStrings);

        foreach (var value in sourceStrings)
        {
            var normalized = value.Trim();
            if (AlphaTokenRegex.IsMatch(normalized))
            {
                AddScore(candidates, normalized, 6);
            }

            foreach (var token in TokenizeAlphabeticWords(normalized))
            {
                AddScore(candidates, token, 3);
            }
        }

        var acrostic = BuildAcrostic(sourceStrings);
        if (!string.IsNullOrWhiteSpace(acrostic) && AlphaTokenRegex.IsMatch(acrostic))
        {
            AddScore(candidates, acrostic, 15);
        }

        var uppercaseOnly = new string(decrypted.Utf8Text.Where(char.IsUpper).ToArray());
        if (!string.IsNullOrWhiteSpace(uppercaseOnly) && AlphaTokenRegex.IsMatch(uppercaseOnly))
        {
            AddScore(candidates, uppercaseOnly, 10);
        }

        var orderedCandidates = candidates
            .OrderByDescending(pair => pair.Value)
            .ThenByDescending(pair => pair.Key.Length)
            .Select(pair => pair.Key)
            .Take(10)
            .ToList();

        var bestGuess = orderedCandidates.FirstOrDefault() ?? string.Empty;
        var summary = bestGuess.Length > 0
            ? "Best candidate selected by marker and frequency score."
            : "No alphabetic candidate could be confidently extracted.";

        _logger.LogInformation("Layer 3 produced {Count} candidates. Best='{Best}'", orderedCandidates.Count, bestGuess);

        return Task.FromResult(new Layer3Result(bestGuess, orderedCandidates, summary));
    }

    private static void TryCollectStringsFromJson(string text, List<string> output)
    {
        try
        {
            using var json = JsonDocument.Parse(text);
            CollectStrings(json.RootElement, output);
        }
        catch
        {
            output.AddRange(text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries));
        }
    }

    private static void CollectStrings(JsonElement element, List<string> output)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                output.Add(element.GetString() ?? string.Empty);
                break;
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    output.Add(property.Name);
                    CollectStrings(property.Value, output);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    CollectStrings(item, output);
                }

                break;
        }
    }

    private static IEnumerable<string> TokenizeAlphabeticWords(string text)
    {
        foreach (var part in Regex.Split(text, "[^A-Za-z]+"))
        {
            if (AlphaTokenRegex.IsMatch(part))
            {
                yield return part;
            }
        }
    }

    private static string BuildAcrostic(IReadOnlyList<string> values)
    {
        var chars = new List<char>();

        foreach (var value in values)
        {
            var first = value.FirstOrDefault(char.IsLetter);
            if (first != default)
            {
                chars.Add(first);
            }

            if (chars.Count >= 24)
            {
                break;
            }
        }

        if (chars.Count < 4)
        {
            return string.Empty;
        }

        return new string(chars.ToArray());
    }

    private static void AddScore(IDictionary<string, int> scores, string candidate, int increment)
    {
        if (string.IsNullOrWhiteSpace(candidate) || !AlphaTokenRegex.IsMatch(candidate))
        {
            return;
        }

        scores.TryGetValue(candidate, out var current);
        scores[candidate] = current + increment;
    }
}
