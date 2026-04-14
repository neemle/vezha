export interface LoginRequest {
  email: string;
  password: string;
}

export interface RegisterRequest {
  email: string;
  password: string;
  name: string;
}

export interface TokenResponse {
  accessToken: string;
  refreshToken: string;
  expiresAt: string;
}

export interface RefreshTokenRequest {
  refreshToken: string;
}

export interface User {
  id: string;
  email: string;
  name: string;
  isPlatformAdmin: boolean;
}

export interface JwtPayload {
  sub: string;
  email: string;
  name?: string;
  preferred_username?: string;
  given_name?: string;
  family_name?: string;
  is_platform_admin?: string;
  exp: number;
  iat: number;
  token_type?: string;
}

export interface OidcConfigResponse {
  issuerUrl: string;
  clientId: string;
}
