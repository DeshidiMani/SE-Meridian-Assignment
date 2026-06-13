namespace SEAssignment.Application.Configuration;

public sealed class AssessmentClientOptions
{
    public const string SectionName = "AssessmentApi";

    public string BaseUrl { get; set; } = string.Empty;

    public string ApiKey { get; set; } = string.Empty;

    public int MaxRetries { get; set; } = 4;

    public int RequestTimeoutSeconds { get; set; } = 30;
}
