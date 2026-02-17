export interface UpdateLicenseDto {
  licenseLevel: string;
  licenseExpiresAt?: string;
}

export interface SetPlatformPauseDto {
  paused: boolean;
}

export interface UpdateIpPolicyDto {
  ipMismatchPolicy: string;
}

export interface UserLicense {
  id: string;
  email: string;
  name: string;
  licenseLevel: string;
  licenseExpiresAt: string | null;
  platformPaused: boolean;
  ipMismatchPolicy: string;
  createdAt: string;
}
