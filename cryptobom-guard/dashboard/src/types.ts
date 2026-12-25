export interface CycloneDXProperty {
  name: string;
  value: string;
}

export interface CycloneDXOccurrence {
  location: string;
  line: number;
  additionalContext: string;
}

export interface CycloneDXComponent {
  "bom-ref": string;
  type: string;
  name: string;
  version: string;
  cryptoProperties?: {
    assetType?: string;
    algorithmProperties?: {
      primitive?: string;
      nistQuantumSecurityLevel?: number;
    };
  };
  evidence?: {
    occurrences?: CycloneDXOccurrence[];
  };
  properties?: CycloneDXProperty[];
}

export interface CycloneDXCBOM {
  bomFormat: string;
  specVersion: string;
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    component?: {
      name: string;
      version: string;
    };
    properties?: CycloneDXProperty[];
  };
  components: CycloneDXComponent[];
}

export type LayerType = "AST" | "BINARY" | "NETWORK_TLS";
export type SeverityType = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface NormalizedFinding {
  id: string;
  algorithm: string;
  version: string;
  layer: LayerType;
  severity: SeverityType;
  location: string;
  shortLocation: string;
  line: number;
  evidence: string;
  quantumVulnerable: boolean;
  hndlScore: number;
  remediation: string;
}

