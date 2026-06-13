using Microsoft.Extensions.DependencyInjection;
using SEAssignment.Application.Abstractions;
using SEAssignment.Application.Services;

namespace SEAssignment.Application.DependencyInjection;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddAssessmentApplication(this IServiceCollection services)
    {
        services.AddSingleton<Layer1Service>();
        services.AddSingleton<Layer2Service>();
        services.AddSingleton<Layer3Service>();
        services.AddSingleton<Layer4Service>();
        services.AddSingleton<IAssessmentWorkflowService, AssessmentWorkflowService>();

        return services;
    }
}
