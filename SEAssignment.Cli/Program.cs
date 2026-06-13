using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SEAssignment.Application.DependencyInjection;
using SEAssignment.Cli;
using SEAssignment.Infrastructure.DependencyInjection;

var host = Host.CreateDefaultBuilder(args)
	.ConfigureAppConfiguration((_, config) =>
	{
		config.SetBasePath(AppContext.BaseDirectory);
		config.AddJsonFile("appsettings.json", optional: false, reloadOnChange: false);
		config.AddEnvironmentVariables(prefix: "SEASSESSMENT_");
	})
	.ConfigureLogging(logging =>
	{
		logging.ClearProviders();
		logging.AddSimpleConsole(options =>
		{
			options.TimestampFormat = "HH:mm:ss ";
			options.SingleLine = true;
		});
	})
	.ConfigureServices((context, services) =>
	{
		services.AddAssessmentApplication();
		services.AddAssessmentInfrastructure(context.Configuration);
		services.AddSingleton<AppRunner>();
	})
	.Build();

using (host)
{
	var app = host.Services.GetRequiredService<AppRunner>();
	var exitCode = await app.RunAsync(args, CancellationToken.None);
	Environment.ExitCode = exitCode;
}
