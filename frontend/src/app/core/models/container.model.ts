export interface ContainerPort {
  privatePort: number;
  publicPort: number;
  protocol: string;
  ip: string;
}

export interface ContainerInfo {
  containerId: string;
  name: string;
  image: string;
  state: string;
  status: string;
  created: number;
  stackName: string;
  serviceName: string;
  ports: ContainerPort[];
  cpuPct: number;
  memoryMib: number;
  memoryLimitMib: number;
  healthStatus: string;
  readKibS: number;
  writeKibS: number;
}

export interface ContainerActionResult {
  success: boolean;
  output?: string;
  error?: string;
}
