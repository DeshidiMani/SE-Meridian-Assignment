namespace SEAssignment.Domain.Models;

public sealed record DiscoveryEndpointResult(
    string Path,
    string Method,
    int StatusCode,
    bool Authenticated,
    string? Detail = null)
{
    public bool IsSuccess => StatusCode is >= 200 and < 300;
}
