using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using SEAssignment.Application.Abstractions;
using SEAssignment.Domain.Constants;
using SEAssignment.Domain.Models;

namespace SEAssignment.Cli;

public sealed class AppRunner
{
    private readonly IAssessmentWorkflowService _workflow;
    private readonly ILogger<AppRunner> _logger;

    public AppRunner(IAssessmentWorkflowService workflow, ILogger<AppRunner> logger)
    {
        _workflow = workflow;
        _logger = logger;
    }

    public async Task<int> RunAsync(string[] args, CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            PrintHelp();
            return 0;
        }

        var command = args[0].Trim().ToLowerInvariant();

        try
        {
            return command switch
            {
                "health" => await RunHealthAsync(cancellationToken),
                "discover" => await RunDiscoverAsync(cancellationToken),
                "clock" => await RunClockAsync(cancellationToken),
                "layer1" => await RunLayer1Async(cancellationToken),
                "layer2" => await RunLayer2Async(cancellationToken),
                "layer3" => await RunLayer3Async(cancellationToken),
                "layer4" => await RunLayer4Async(cancellationToken),
                "run-all" => await RunAllAsync(cancellationToken),
                "submit" => await RunSubmitAsync(args, cancellationToken),
                _ => HandleUnknown(command),
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Command execution failed.");
            return 1;
        }
    }

    private async Task<int> RunHealthAsync(CancellationToken cancellationToken)
    {
        var isHealthy = await _workflow.CheckHealthAsync(cancellationToken);
        Console.WriteLine(isHealthy ? "Health: OK" : "Health: FAILED");
        return isHealthy ? 0 : 1;
    }

    private async Task<int> RunDiscoverAsync(CancellationToken cancellationToken)
    {
        var catalog = await _workflow.DiscoverEndpointsAsync(cancellationToken);

        Console.WriteLine("Discovered endpoints:");
        Console.WriteLine($"  Submission: {catalog.SubmissionPath ?? "(not found)"}");
        Console.WriteLine($"  Dataset   : {catalog.DatasetPath ?? "(not found)"}");
        Console.WriteLine($"  Key       : {catalog.DecryptionKeyPath ?? "(not found)"}");
        Console.WriteLine($"  Clock     : {catalog.ClockPath ?? "(not found)"}");

        WriteJson("artifacts/discovery.json", new
        {
            catalog.SubmissionPath,
            catalog.DatasetPath,
            catalog.DecryptionKeyPath,
            catalog.ClockPath,
            Paths = catalog.SuccessfulPaths,
        });

        return 0;
    }

    private async Task<int> RunClockAsync(CancellationToken cancellationToken)
    {
        var catalog = await _workflow.DiscoverEndpointsAsync(cancellationToken);
        var status = await _workflow.GetClockStatusAsync(catalog, cancellationToken);

        if (status is null)
        {
            Console.WriteLine("Clock endpoint not found.");
            return 1;
        }

        Console.WriteLine($"Remaining: {status.Remaining}");
        Console.WriteLine($"ExpiresAt: {status.ExpiresAt}");
        Console.WriteLine($"Raw      : {status.RawPayload}");

        return 0;
    }

    private async Task<int> RunLayer1Async(CancellationToken cancellationToken)
    {
        var catalog = await _workflow.DiscoverEndpointsAsync(cancellationToken);
        var layer1 = await _workflow.SolveLayer1Async(catalog, cancellationToken);

        Console.WriteLine("Layer 1 solved.");
        Console.WriteLine($"Source : {layer1.SourcePath}");
        Console.WriteLine($"Pages  : {layer1.PageCount}");
        Console.WriteLine($"Bytes  : {layer1.ByteCount}");
        Console.WriteLine($"SHA256 : {layer1.Sha256Hex}");

        WriteJson("artifacts/layer1.json", new
        {
            layer1.SourcePath,
            layer1.PageCount,
            layer1.ByteCount,
            layer1.Sha256Hex,
        });

        return 0;
    }

    private async Task<int> RunLayer2Async(CancellationToken cancellationToken)
    {
        var catalog = await _workflow.DiscoverEndpointsAsync(cancellationToken);
        var layer1 = await _workflow.SolveLayer1Async(catalog, cancellationToken);
        var layer2 = await _workflow.SolveLayer2Async(catalog, layer1, cancellationToken);

        Console.WriteLine("Layer 2 solved.");
        Console.WriteLine($"Algorithm: {layer2.Algorithm}");
        Console.WriteLine($"Bytes    : {layer2.DecryptedBytes.Length}");

        var preview = layer2.Utf8Text.Length > 400 ? layer2.Utf8Text[..400] : layer2.Utf8Text;
        WriteText("artifacts/layer2.txt", layer2.Utf8Text);
        WriteJson("artifacts/layer2.summary.json", new
        {
            layer2.Algorithm,
            layer2.KeySourcePath,
            Preview = preview,
        });

        return 0;
    }

    private async Task<int> RunLayer3Async(CancellationToken cancellationToken)
    {
        var catalog = await _workflow.DiscoverEndpointsAsync(cancellationToken);
        var layer1 = await _workflow.SolveLayer1Async(catalog, cancellationToken);
        var layer2 = await _workflow.SolveLayer2Async(catalog, layer1, cancellationToken);
        var layer3 = await _workflow.SolveLayer3Async(layer2, cancellationToken);

        Console.WriteLine("Layer 3 solved.");
        Console.WriteLine($"Best Guess: {layer3.BestGuess}");
        Console.WriteLine($"Candidates: {string.Join(", ", layer3.Candidates)}");

        WriteJson("artifacts/layer3.json", new
        {
            layer3.BestGuess,
            layer3.Candidates,
            layer3.StrategySummary,
        });

        return 0;
    }

    private async Task<int> RunLayer4Async(CancellationToken cancellationToken)
    {
        var catalog = await _workflow.DiscoverEndpointsAsync(cancellationToken);
        var layer1 = await _workflow.SolveLayer1Async(catalog, cancellationToken);
        var layer2 = await _workflow.SolveLayer2Async(catalog, layer1, cancellationToken);
        var layer4 = await _workflow.SolveLayer4Async(layer2, cancellationToken);

        Console.WriteLine("Layer 4 analysis:");
        foreach (var insight in layer4)
        {
            Console.WriteLine($"- {insight.Title}: {insight.Value}");
        }

        WriteJson("artifacts/layer4.json", layer4);
        WriteJson("challenges/core-layers/layer4-insights.json", layer4);

        return 0;
    }

    private async Task<int> RunAllAsync(CancellationToken cancellationToken)
    {
        var run = await _workflow.RunAllAsync(cancellationToken);

        Console.WriteLine("Solved all layers (without submitting).");
        Console.WriteLine($"Layer1 SHA  : {run.Layer1.Sha256Hex}");
        Console.WriteLine($"Layer3 guess: {run.Layer3.BestGuess}");

        WriteJson("artifacts/run-all.json", new
        {
            run.Endpoints.SubmissionPath,
            run.Endpoints.DatasetPath,
            run.Endpoints.DecryptionKeyPath,
            run.Endpoints.ClockPath,
            Layer1 = new
            {
                run.Layer1.SourcePath,
                run.Layer1.PageCount,
                run.Layer1.ByteCount,
                run.Layer1.Sha256Hex,
            },
            Layer2 = new
            {
                run.Layer2.Algorithm,
                run.Layer2.KeySourcePath,
                ByteCount = run.Layer2.DecryptedBytes.Length,
            },
            Layer3 = run.Layer3,
            Layer4 = run.Layer4Insights,
        });

        WriteText("artifacts/decrypted.txt", run.Layer2.Utf8Text);
        WriteJson("challenges/core-layers/evidence.json", new
        {
            run.Layer1.Sha256Hex,
            run.Layer3.BestGuess,
            Layer4Count = run.Layer4Insights.Count,
            Date = DateTimeOffset.UtcNow,
        });

        return 0;
    }

    private async Task<int> RunSubmitAsync(string[] args, CancellationToken cancellationToken)
    {
        if (args.Length < 3)
        {
            Console.WriteLine("Usage: submit <type> <value> [notes]");
            return 1;
        }

        var type = NormalizeSubmitType(args[1]);
        var value = args[2];
        var notes = args.Length >= 4 ? string.Join(' ', args.Skip(3)) : null;

        if (type.Equals(LayerTypes.Layer4, StringComparison.OrdinalIgnoreCase) && string.IsNullOrWhiteSpace(notes))
        {
            notes = "Submitted via SEAssignment.Cli";
        }

        var catalog = await _workflow.DiscoverEndpointsAsync(cancellationToken);
        var response = await _workflow.SubmitAsync(new AssessmentSubmission(type, value, notes), catalog, cancellationToken);

        Console.WriteLine($"Submission accepted. Status={(int)response.StatusCode}");
        Console.WriteLine(response.BodyText);

        WriteJson("artifacts/last-submission.json", new
        {
            Type = type,
            Value = value,
            Notes = notes,
            Status = (int)response.StatusCode,
            Response = response.BodyText,
            Timestamp = DateTimeOffset.UtcNow,
        });

        return 0;
    }

    private static int HandleUnknown(string command)
    {
        Console.WriteLine($"Unknown command '{command}'.");
        PrintHelp();
        return 1;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("SE Assessment CLI Commands:");
        Console.WriteLine("  health                     -> call unauthenticated health endpoint");
        Console.WriteLine("  discover                   -> probe likely hidden endpoints");
        Console.WriteLine("  clock                      -> show time remaining if endpoint is discovered");
        Console.WriteLine("  layer1                     -> fetch dataset and compute byte integrity hash");
        Console.WriteLine("  layer2                     -> decrypt payload with issued key");
        Console.WriteLine("  layer3                     -> compute best alphabetic answer candidate");
        Console.WriteLine("  layer4                     -> generate qualitative analysis insights");
        Console.WriteLine("  run-all                    -> execute layers 1-4 and persist artifacts");
        Console.WriteLine("  submit <type> <value> ... -> submit result to assessment endpoint");
        Console.WriteLine();
        Console.WriteLine("Common type aliases: layer1, layer2, layer3, layer4, repo");
        Console.WriteLine($"Resolved API types: {LayerTypes.Layer1}, {LayerTypes.Layer2}, {LayerTypes.Layer3}, {LayerTypes.Layer4}, {LayerTypes.Transcript}, {LayerTypes.Repo}");
    }

    private static string NormalizeSubmitType(string rawType)
    {
        return rawType.Trim().ToLowerInvariant() switch
        {
            "layer1" => LayerTypes.Layer1,
            "layer2" => LayerTypes.Layer2,
            "layer3" => LayerTypes.Layer3,
            "layer4" => LayerTypes.Layer4,
            _ => rawType,
        };
    }

    private static void WriteJson<T>(string relativePath, T payload)
    {
        EnsureParent(relativePath);
        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(relativePath, json, Encoding.UTF8);
    }

    private static void WriteText(string relativePath, string text)
    {
        EnsureParent(relativePath);
        File.WriteAllText(relativePath, text, Encoding.UTF8);
    }

    private static void EnsureParent(string relativePath)
    {
        var fullPath = Path.GetFullPath(relativePath);
        var directory = Path.GetDirectoryName(fullPath);

        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }
    }
}
