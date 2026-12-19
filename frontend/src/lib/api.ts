const API_BASE = '/api/v1';

export interface ApiResponse<T> {
  data?: T;
  error?: string;
  message?: string;
}

export interface Scan {
  id: string;
  repo: string;
  status: string;
  findings: number;
  created_at: string;
  target?: string;
  target_type?: string;
  scan_types?: string[];
  risk_score?: number;
  security_grade?: string;
}

export interface Finding {
  id: string;
  severity: string;
  title: string;
  location: string;
  status: string;
  cve_id?: string;
  cvss?: number;
  description?: string;
  affected_assets?: number;
  discovered?: string;
  cwe_id?: string;
  cvss_vector?: string;
  attack_vector?: string;
  exploit_available?: boolean;
  kev_listed?: boolean;
  nvd_published?: boolean;
  confidence?: number;
  remediation_suggested?: string;
  remediation_diff?: string;
  first_seen?: string;
  last_seen?: string;
  attack_graph_node_id?: string;
  related_findings?: string[];
}

export interface ScanResult {
  scan_id: string;
  status: string;
  progress: number;
  findings_count: number;
  findings?: Finding[];
  scan_type?: string;
  target?: string;
  target_type?: string;
  started_at?: string;
  completed_at?: string;
  duration_seconds?: number;
  risk_score?: number;
  security_grade?: string;
  attack_graph_weight?: number;
  raw_output?: any;
  scan_config?: any;
  attack_graph?: any;
  critical_count?: number;
  high_count?: number;
  medium_count?: number;
  low_count?: number;
  info_count?: number;
}

export interface AttackGraph {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  generated_at?: string;
}

export interface AttackGraphNode {
  id: string;
  label: string;
  severity: string;
  type: string;
  cwe?: string;
  file?: string;
  confidence?: number;
  exploit?: boolean;
  kev?: boolean;
  x?: number;
  y?: number;
  z?: number;
}

export interface AttackGraphEdge {
  from: string;
  to: string;
  type: string;
  weight?: number;
}

export interface Remediation {
  id: string;
  finding_id: string;
  fix_type: string;
  language?: string;
  file_path?: string;
  patch_content?: string;
  explanation?: string;
  ai_confidence?: string;
  created_at?: string;
}

export interface ThreatModel {
  id: string;
  scan_id: string;
  attack_graph: any;
  risk_score?: string;
  created_at?: string;
}

export interface ComplianceReport {
  id: string;
  framework: string;
  status: string;
  score: number;
  last_assessed: string;
  findings_count: number;
}

export interface SBOM {
  id: string;
  component_name: string;
  version: string;
  supplier: string;
  licenses: string[];
  vulnerabilities: string[];
  purl: string;
}

export interface AuditLog {
  id: string;
  action: string;
  user: string;
  timestamp: string;
  details: any;
  ip_address?: string;
}

export interface RiskAssessment {
  id: string;
  asset: string;
  risk_level: string;
  score: number;
  factors: string[];
  mitigation: string[];
  last_updated: string;
}

export interface Policy {
  id: string;
  name: string;
  type: string;
  severity: string;
  description: string;
  enabled: boolean;
  rules: any[];
}

class ApiClient {
  private baseUrl: string;

  constructor(baseUrl: string = API_BASE) {
    this.baseUrl = baseUrl;
  }

  private async request<T>(
    endpoint: string,
    options: RequestInit = {}
  ): Promise<ApiResponse<T>> {
    try {
      const url = `${this.baseUrl}${endpoint}`;
      const response = await fetch(url, {
        headers: {
          'Content-Type': 'application/json',
          ...options.headers,
        },
        ...options,
      });

      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }

      const data = await response.json();
      return { data };
    } catch (error) {
      console.error('API request failed:', error);
      return { error: error instanceof Error ? error.message : 'Unknown error' };
    }
  }

  // Dashboard APIs
  async getHealth() {
    return this.request('/health');
  }

  async getScanners() {
    return this.request('/scanners');
  }

  async getScans(): Promise<ApiResponse<{ scans: Scan[]; total: number }>> {
    return this.request('/scans');
  }

  async getFindings(): Promise<ApiResponse<{ findings: Finding[]; total: number }>> {
    return this.request('/findings');
  }

  // Scanner APIs
  async createScan(data: { repo_url: string; branch?: string; scan_types?: string[] }) {
    return this.request('/scanner/scan', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async getScanStatus(scanId: string): Promise<ApiResponse<ScanResult>> {
    return this.request(`/scanner/scan/${scanId}`);
  }

  async getScanFindings(scanId: string): Promise<ApiResponse<{ findings: Finding[]; total: number }>> {
    return this.request(`/scanner/scan/${scanId}/findings`);
  }

  async runTrivyScan(data: { target: string; target_type?: string; mode?: string }) {
    return this.request('/scan/trivy', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async runZapScan(data: { target: string; scan_type?: string }) {
    return this.request('/scan/zap', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async runSemgrepScan(data: { target: string; scan_mode?: string }) {
    return this.request('/scan/semgrep', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  // Attack Graph APIs
  async createAttackGraph(data: any) {
    return this.request('/attack-graph', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async getAttackGraph(scanId: string): Promise<ApiResponse<AttackGraph>> {
    return this.request(`/attack-graph/${scanId}`);
  }

  // Remediation APIs
  async getRemediations(findingId: string): Promise<ApiResponse<{ remediations: Remediation[] }>> {
    return this.request(`/remediations/${findingId}`);
  }

  async generateRemediation(findingId: string, data: any): Promise<ApiResponse<Remediation>> {
    return this.request(`/remediations/${findingId}/generate`, {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async applyRemediation(remediationId: string): Promise<ApiResponse<any>> {
    return this.request(`/remediations/${remediationId}/apply`, {
      method: 'POST',
    });
  }

  // Threat Modeling APIs
  async getThreatModels(): Promise<ApiResponse<{ models: ThreatModel[] }>> {
    return this.request('/threat-models');
  }

  async createThreatModel(data: any): Promise<ApiResponse<ThreatModel>> {
    return this.request('/threat-models', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async getThreatModel(modelId: string): Promise<ApiResponse<ThreatModel>> {
    return this.request(`/threat-models/${modelId}`);
  }

  // Compliance APIs
  async getComplianceReports(): Promise<ApiResponse<{ reports: ComplianceReport[] }>> {
    return this.request('/compliance/reports');
  }

  async generateComplianceReport(framework: string): Promise<ApiResponse<ComplianceReport>> {
    return this.request('/compliance/generate', {
      method: 'POST',
      body: JSON.stringify({ framework }),
    });
  }

  async getComplianceDetails(reportId: string): Promise<ApiResponse<ComplianceReport>> {
    return this.request(`/compliance/reports/${reportId}`);
  }

  // SBOM APIs
  async getSBOMs(): Promise<ApiResponse<{ sboms: SBOM[] }>> {
    return this.request('/sbom');
  }

  async generateSBOM(target: string): Promise<ApiResponse<SBOM>> {
    return this.request('/sbom/generate', {
      method: 'POST',
      body: JSON.stringify({ target }),
    });
  }

  async getSBOMDetails(sbomId: string): Promise<ApiResponse<SBOM>> {
    return this.request(`/sbom/${sbomId}`);
  }

  // CI/CD Integration APIs
  async getCICDIntegrations(): Promise<ApiResponse<{ integrations: any[] }>> {
    return this.request('/cicd/integrations');
  }

  async createCICDIntegration(data: any): Promise<ApiResponse<any>> {
    return this.request('/cicd/integrations', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async updateCICDIntegration(integrationId: string, data: any): Promise<ApiResponse<any>> {
    return this.request(`/cicd/integrations/${integrationId}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    });
  }

  async deleteCICDIntegration(integrationId: string): Promise<ApiResponse<any>> {
    return this.request(`/cicd/integrations/${integrationId}`, {
      method: 'DELETE',
    });
  }

  // Audit Logs APIs
  async getAuditLogs(params?: any): Promise<ApiResponse<{ logs: AuditLog[]; total: number }>> {
    const queryString = params ? `?${new URLSearchParams(params).toString()}` : '';
    return this.request(`/audit/logs${queryString}`);
  }

  async getAuditLogDetails(logId: string): Promise<ApiResponse<AuditLog>> {
    return this.request(`/audit/logs/${logId}`);
  }

  // Evidence Chain APIs
  async getEvidenceChain(scanId: string): Promise<ApiResponse<{ evidence: any[] }>> {
    return this.request(`/evidence/${scanId}`);
  }

  async verifyEvidence(evidenceId: string): Promise<ApiResponse<{ verified: boolean; hash: string }>> {
    return this.request(`/evidence/${evidenceId}/verify`, {
      method: 'POST',
    });
  }

  // Risk Management APIs
  async getRiskAssessments(): Promise<ApiResponse<{ assessments: RiskAssessment[] }>> {
    return this.request('/risk/assessments');
  }

  async createRiskAssessment(data: any): Promise<ApiResponse<RiskAssessment>> {
    return this.request('/risk/assessments', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async updateRiskAssessment(assessmentId: string, data: any): Promise<ApiResponse<RiskAssessment>> {
    return this.request(`/risk/assessments/${assessmentId}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    });
  }

  // Policy Management APIs
  async getPolicies(): Promise<ApiResponse<{ policies: Policy[] }>> {
    return this.request('/policies');
  }

  async createPolicy(data: any): Promise<ApiResponse<Policy>> {
    return this.request('/policies', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  async updatePolicy(policyId: string, data: any): Promise<ApiResponse<Policy>> {
    return this.request(`/policies/${policyId}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    });
  }

  async deletePolicy(policyId: string): Promise<ApiResponse<any>> {
    return this.request(`/policies/${policyId}`, {
      method: 'DELETE',
    });
  }

  // Cloud Security APIs
  async getCloudAssets(provider?: string): Promise<ApiResponse<{ assets: any[] }>> {
    const queryString = provider ? `?provider=${provider}` : '';
    return this.request(`/cloud/assets${queryString}`);
  }

  async scanCloudAsset(assetId: string): Promise<ApiResponse<any>> {
    return this.request(`/cloud/assets/${assetId}/scan`, {
      method: 'POST',
    });
  }

  // Secrets Detection APIs
  async scanSecrets(target: string): Promise<ApiResponse<{ findings: Finding[] }>> {
    return this.request('/secrets/scan', {
      method: 'POST',
      body: JSON.stringify({ target }),
    });
  }

  async getSecretFindings(): Promise<ApiResponse<{ findings: Finding[] }>> {
    return this.request('/secrets/findings');
  }

  // Supply Chain Security APIs
  async getSupplyChainRisks(): Promise<ApiResponse<{ risks: any[] }>> {
    return this.request('/supply-chain/risks');
  }

  async analyzeSupplyChain(target: string): Promise<ApiResponse<{ analysis: any }>> {
    return this.request('/supply-chain/analyze', {
      method: 'POST',
      body: JSON.stringify({ target }),
    });
  }

  // Settings APIs
  async getSettings(): Promise<ApiResponse<any>> {
    return this.request('/settings');
  }

  async updateSettings(data: any): Promise<ApiResponse<any>> {
    return this.request('/settings', {
      method: 'PUT',
      body: JSON.stringify(data),
    });
  }
}

export const api = new ApiClient();
