using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Vezha.Domain.Interfaces;
using Vezha.Infrastructure.Data;

namespace Vezha.UnitTests.Helpers;

public static class TestDbContextHelper
{
    public static BusinessDbContext CreateInMemoryContext(string? dbName = null)
    {
        var options = new DbContextOptionsBuilder<BusinessDbContext>()
            .UseInMemoryDatabase(dbName ?? Guid.NewGuid().ToString())
            .Options;
        var context = new BusinessDbContext(options);
        context.Database.EnsureCreated();
        return context;
    }

    public static (Mock<IServiceScopeFactory> Factory, BusinessDbContext Db) CreateScopeFactory(string? dbName = null)
    {
        var db = CreateInMemoryContext(dbName);
        var mockScope = new Mock<IServiceScope>();
        var mockServiceProvider = new Mock<IServiceProvider>();
        var mockMetricsWriter = new Mock<IMetricsWriter>();
        mockMetricsWriter
            .Setup(m => m.WriteHostMetricsAsync(It.IsAny<IReadOnlyList<HostMetricRow>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        mockMetricsWriter
            .Setup(m => m.WriteProcessMetricsAsync(It.IsAny<IReadOnlyList<ProcessMetricRow>>(), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        mockServiceProvider
            .Setup(sp => sp.GetService(typeof(IBusinessDbContext)))
            .Returns(db);
        mockServiceProvider
            .Setup(sp => sp.GetService(typeof(IMetricsWriter)))
            .Returns(mockMetricsWriter.Object);
        mockScope
            .Setup(s => s.ServiceProvider)
            .Returns(mockServiceProvider.Object);
        var mockFactory = new Mock<IServiceScopeFactory>();
        mockFactory
            .Setup(f => f.CreateScope())
            .Returns(mockScope.Object);
        return (mockFactory, db);
    }
}
