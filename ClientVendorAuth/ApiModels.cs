namespace ClientVendorAuth;

public sealed record TokenRequest(string Vendor, string? CredentialName);

public sealed record CredentialOnlyRequest(string? CredentialName);

public sealed record TokenResponse(string Vendor, string CredentialName, string AccessToken, DateTimeOffset ExpiresAt);

public sealed record HealthResponse(string Status, string Service, DateTimeOffset Timestamp);

public sealed record ErrorResponse(string Message);
