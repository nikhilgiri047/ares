/**
 * ARES JavaScript SDK - JavaScript client library for ARES.
 * World-first: JavaScript SDK with attack graph correlation.
 */

class ARESClient {
  /**
   * Create ARES client.
   * @param {string} apiKey - API key
   * @param {string} baseUrl - Base URL
   */
  constructor(apiKey, baseUrl = 'https://api.ares-platform.com') {
    this.apiKey = apiKey;
    this.baseUrl = baseUrl;
  }

  /**
   * Scan a repository.
   * @param {string} repoUrl - Repository URL
   * @param {string} branch - Branch name
   * @returns {Promise<Object>} Scan result
   */
  async scanRepository(repoUrl, branch = 'main') {
    const response = await fetch(`${this.baseUrl}/api/v1/scanner/scan`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ repo_url: repoUrl, branch })
    });
    return response.json();
  }

  /**
   * Get scan results.
   * @param {string} scanId - Scan ID
   * @returns {Promise<Object>} Scan results
   */
  async getScanResults(scanId) {
    const response = await fetch(`${this.baseUrl}/api/v1/scanner/scan/${scanId}`, {
      headers: {
        'Authorization': `Bearer ${this.apiKey}`
      }
    });
    return response.json();
  }

  /**
   * Get findings.
   * @param {number} limit - Maximum number of results
   * @param {string} severity - Optional severity filter
   * @returns {Promise<Array>} List of findings
   */
  async getFindings(limit = 100, severity = null) {
    const params = new URLSearchParams({ limit: limit.toString() });
    if (severity) params.append('severity', severity);

    const response = await fetch(`${this.baseUrl}/api/v1/vuln-management/findings?${params}`, {
      headers: {
        'Authorization': `Bearer ${this.apiKey}`
      }
    });
    return response.json();
  }

  /**
   * Get attack graph for a finding.
   * @param {string} findingId - Finding ID
   * @returns {Promise<Object>} Attack graph
   */
  async getAttackGraph(findingId) {
    const response = await fetch(`${this.baseUrl}/api/v1/attack-graph/${findingId}`, {
      headers: {
        'Authorization': `Bearer ${this.apiKey}`
      }
    });
    return response.json();
  }

  /**
   * Generate SBOM.
   * @param {string} repoUrl - Repository URL
   * @param {string} format - SBOM format
   * @returns {Promise<Object>} SBOM data
   */
  async generateSBOM(repoUrl, format = 'cyclonedx') {
    const response = await fetch(`${this.baseUrl}/api/v1/sbom/generate`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ repo_url: repoUrl, format })
    });
    return response.json();
  }

  /**
   * Create a report.
   * @param {string} templateId - Report template ID
   * @param {Object} data - Report data
   * @returns {Promise<Object>} Report
   */
  async createReport(templateId, data) {
    const response = await fetch(`${this.baseUrl}/api/v1/report/generate`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ template_id: templateId, data })
    });
    return response.json();
  }
}

// Export for Node.js
if (typeof module !== 'undefined' && module.exports) {
  module.exports = ARESClient;
}
