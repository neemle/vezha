/**
 * The agent-facing gRPC endpoint of this installation (protocol://host), derived from the page
 * the operator is looking at: the stack serves gRPC on `grpc.<web host>`. The agent CLI defaults
 * to the hosted `https://grpc.app.vezha.io`, so a self-hosted install must pass this explicitly
 * (VEZHA-232). One source for the Agent page and the server-list OTP card.
 */
export function grpcEndpoint(): string {
  return `${window.location.protocol}//grpc.${window.location.host}`;
}
