using System.Text.Json;

namespace SEAssignment.Domain.Models;

public sealed record ApiErrorEnvelope(string Error, JsonElement? Extra = null);
