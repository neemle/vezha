export interface ServiceInfo {
  name: string;
  displayName: string;
  status: string;
  enabled: boolean;
  description: string;
  isAgent: boolean;
}

export interface ServiceActionResult {
  success: boolean;
  output?: string;
  error?: string;
}
