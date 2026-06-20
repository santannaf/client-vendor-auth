using ClientVendorAuth;
using VendorAuthentication.Abstractions;
using VendorAuthentication.DependencyInjection;

var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.TypeInfoResolverChain.Insert(0, ApiJsonContext.Default);
});

builder.Services.AddVendorAuthentication(builder.Configuration.GetSection("VendorAuthentication"));

var app = builder.Build();

app.MapGet("/", () =>
    Results.Json(
        new HealthResponse("ok", "ClientVendorAuth", DateTimeOffset.UtcNow),
        ApiJsonContext.Default.HealthResponse));

app.MapPost("/auth/token", async (TokenRequest req, IVendorAuthenticationService svc, CancellationToken ct) =>
{
    if (!TryParseVendor(req.Vendor, out var vendor))
    {
        return Results.Json(
            new ErrorResponse($"Unknown vendor '{req.Vendor}'."),
            ApiJsonContext.Default.ErrorResponse,
            statusCode: StatusCodes.Status400BadRequest);
    }

    var credentialName = NormalizeCredential(req.CredentialName);

    try
    {
        var token = await svc.GetAccessTokenAsync(vendor, credentialName, ct);
        return Token(token);
    }
    catch (NotImplementedException ex)
    {
        return NotImplementedResult(vendor.ToString(), ex);
    }
    catch (HttpRequestException ex)
    {
        return UnreachableResult(vendor.ToString(), ex);
    }
    catch (TaskCanceledException) when (!ct.IsCancellationRequested)
    {
        return TimeoutResult(vendor.ToString());
    }
    catch (VendorAuthenticationException ex)
    {
        return BadGatewayResult(ex.Message);
    }
});

app.MapPost("/auth/invalidate", async (TokenRequest req, IVendorAuthenticationService svc, CancellationToken ct) =>
{
    if (!TryParseVendor(req.Vendor, out var vendor))
    {
        return Results.Json(
            new ErrorResponse($"Unknown vendor '{req.Vendor}'."),
            ApiJsonContext.Default.ErrorResponse,
            statusCode: StatusCodes.Status400BadRequest);
    }

    await svc.InvalidateTokenAsync(vendor, NormalizeCredential(req.CredentialName), ct);
    return Results.NoContent();
});

app.MapPost("/auth/token-default", async (CredentialOnlyRequest? req, IVendorAuthenticationService svc, CancellationToken ct) =>
{
    var credentialName = NormalizeCredential(req?.CredentialName);

    try
    {
        var token = await svc.GetDefaultAccessTokenAsync(credentialName, ct);
        return Token(token);
    }
    catch (VendorAuthenticationException ex) when (ex.Message.Contains("DefaultVendor", StringComparison.OrdinalIgnoreCase))
    {
        return Results.Json(
            new ErrorResponse($"DefaultVendor not configured: {ex.Message}"),
            ApiJsonContext.Default.ErrorResponse,
            statusCode: StatusCodes.Status500InternalServerError);
    }
    catch (NotImplementedException ex)
    {
        return NotImplementedResult("default", ex);
    }
    catch (HttpRequestException ex)
    {
        return UnreachableResult("default", ex);
    }
    catch (TaskCanceledException) when (!ct.IsCancellationRequested)
    {
        return TimeoutResult("default");
    }
    catch (VendorAuthenticationException ex)
    {
        return BadGatewayResult(ex.Message);
    }
});

app.MapPost("/auth/invalidate-default", async (CredentialOnlyRequest? req, IVendorAuthenticationService svc, CancellationToken ct) =>
{
    var credentialName = NormalizeCredential(req?.CredentialName);

    try
    {
        await svc.InvalidateDefaultTokenAsync(credentialName, ct);
        return Results.NoContent();
    }
    catch (VendorAuthenticationException ex) when (ex.Message.Contains("DefaultVendor", StringComparison.OrdinalIgnoreCase))
    {
        return Results.Json(
            new ErrorResponse($"DefaultVendor not configured: {ex.Message}"),
            ApiJsonContext.Default.ErrorResponse,
            statusCode: StatusCodes.Status500InternalServerError);
    }
});

app.Run();
return;

static bool TryParseVendor(string? raw, out AuthVendor vendor)
{
    vendor = default;
    if (string.IsNullOrWhiteSpace(raw)) return false;
    return Enum.TryParse(raw, ignoreCase: true, out vendor) && Enum.IsDefined(vendor);
}

static string NormalizeCredential(string? raw) =>
    string.IsNullOrWhiteSpace(raw) ? "default" : raw;

static IResult Token(VendorToken token) =>
    Results.Json(
        new TokenResponse(token.Vendor.ToString(), token.CredentialName, token.AccessToken, token.ExpiresAt),
        ApiJsonContext.Default.TokenResponse);

static IResult NotImplementedResult(string label, Exception ex) =>
    Results.Json(
        new ErrorResponse($"Vendor '{label}' is not implemented: {ex.Message}"),
        ApiJsonContext.Default.ErrorResponse,
        statusCode: StatusCodes.Status501NotImplemented);

static IResult UnreachableResult(string label, Exception ex) =>
    Results.Json(
        new ErrorResponse($"Vendor '{label}' is unreachable: {ex.Message}"),
        ApiJsonContext.Default.ErrorResponse,
        statusCode: StatusCodes.Status502BadGateway);

static IResult TimeoutResult(string label) =>
    Results.Json(
        new ErrorResponse($"Vendor '{label}' request timed out."),
        ApiJsonContext.Default.ErrorResponse,
        statusCode: StatusCodes.Status504GatewayTimeout);

static IResult BadGatewayResult(string message) =>
    Results.Json(
        new ErrorResponse(message),
        ApiJsonContext.Default.ErrorResponse,
        statusCode: StatusCodes.Status502BadGateway);
