namespace Vezha.Domain.Enums;

public enum RejectionReason
{
    Unspecified = 0,
    InvalidCert = 1,
    ServerNotFound = 2,
    IpMismatchRejected = 3,
    ClusterDisabled = 4
}
