using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SEAssignment.Application.Abstractions;
using SEAssignment.Application.Configuration;
using SEAssignment.Infrastructure.Http;

namespace SEAssignment.Infrastructure.DependencyInjection;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddAssessmentInfrastructure(this IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<AssessmentClientOptions>(configuration.GetSection(AssessmentClientOptions.SectionName));

        services.AddHttpClient<IAssessmentApiClient, AssessmentApiClient>();

        return services;
    }
}
