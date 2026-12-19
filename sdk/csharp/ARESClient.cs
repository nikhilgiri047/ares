// ARES C# SDK - C# client library for ARES.
// World-first: C# SDK with attack graph correlation.

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace ARES.SDK
{
    /// <summary>
    /// ARES API client
    /// </summary>
    public class ARESClient
    {
        private readonly string _apiKey;
        private readonly string _baseUrl;
        private readonly HttpClient _httpClient;
        private readonly JsonSerializerOptions _jsonOptions;

        /// <summary>
        /// Create ARES client.
        /// </summary>
        /// <param name="apiKey">API key</param>
        /// <param name="baseUrl">Base URL</param>
        public ARESClient(string apiKey, string baseUrl = "https://api.ares-platform.com")
        {
            _apiKey = apiKey;
            _baseUrl = baseUrl;
            _httpClient = new HttpClient();
            _httpClient.DefaultRequestHeaders.Authorization = 
                new AuthenticationHeaderValue("Bearer", apiKey);
            _httpClient.DefaultRequestHeaders.Accept.Add(
                new MediaTypeWithQualityHeaderValue("application/json"));
            _jsonOptions = new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            };
        }

        /// <summary>
        /// Scan a repository.
        /// </summary>
        /// <param name="repoUrl">Repository URL</param>
        /// <param name="branch">Branch name</param>
        /// <returns>Scan result</returns>
        public async Task<ScanResult> ScanRepositoryAsync(string repoUrl, string branch = "main")
        {
            var request = new
            {
                repo_url = repoUrl,
                branch = branch
            };

            var json = JsonSerializer.Serialize(request);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _httpClient.PostAsync(
                $"{_baseUrl}/api/v1/scanner/scan", content);
            response.EnsureSuccessStatusCode();

            var responseJson = await response.Content.ReadAsStringAsync();
            return JsonSerializer.Deserialize<ScanResult>(responseJson, _jsonOptions);
        }

        /// <summary>
        /// Get scan results.
        /// </summary>
        /// <param name="scanId">Scan ID</param>
        /// <returns>Scan results</returns>
        public async Task<ScanResult> GetScanResultsAsync(string scanId)
        {
            var response = await _httpClient.GetAsync(
                $"{_baseUrl}/api/v1/scanner/scan/{scanId}");
            response.EnsureSuccessStatusCode();

            var responseJson = await response.Content.ReadAsStringAsync();
            return JsonSerializer.Deserialize<ScanResult>(responseJson, _jsonOptions);
        }

        /// <summary>
        /// Get findings.
        /// </summary>
        /// <param name="limit">Maximum number of results</param>
        /// <param name="severity">Optional severity filter</param>
        /// <returns>List of findings</returns>
        public async Task<List<Finding>> GetFindingsAsync(int limit = 100, string severity = null)
        {
            var url = $"{_baseUrl}/api/v1/vuln-management/findings?limit={limit}";
            if (!string.IsNullOrEmpty(severity))
            {
                url += $"&severity={severity}";
            }

            var response = await _httpClient.GetAsync(url);
            response.EnsureSuccessStatusCode();

            var responseJson = await response.Content.ReadAsStringAsync();
            return JsonSerializer.Deserialize<List<Finding>>(responseJson, _jsonOptions);
        }

        /// <summary>
        /// Get attack graph for a finding.
        /// </summary>
        /// <param name="findingId">Finding ID</param>
        /// <returns>Attack graph</returns>
        public async Task<AttackGraph> GetAttackGraphAsync(string findingId)
        {
            var response = await _httpClient.GetAsync(
                $"{_baseUrl}/api/v1/attack-graph/{findingId}");
            response.EnsureSuccessStatusCode();

            var responseJson = await response.Content.ReadAsStringAsync();
            return JsonSerializer.Deserialize<AttackGraph>(responseJson, _jsonOptions);
        }

        /// <summary>
        /// Generate SBOM.
        /// </summary>
        /// <param name="repoUrl">Repository URL</param>
        /// <param name="format">SBOM format</param>
        /// <returns>SBOM data</returns>
        public async Task<SBOM> GenerateSBOMAsync(string repoUrl, string format = "cyclonedx")
        {
            var request = new
            {
                repo_url = repoUrl,
                format = format
            };

            var json = JsonSerializer.Serialize(request);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            var response = await _httpClient.PostAsync(
                $"{_baseUrl}/api/v1/sbom/generate", content);
            response.EnsureSuccessStatusCode();

            var responseJson = await response.Content.ReadAsStringAsync();
            return JsonSerializer.Deserialize<SBOM>(responseJson, _jsonOptions);
        }
    }

    // Data models
    public class ScanResult
    {
        public string ScanId { get; set; }
        public string Status { get; set; }
        public List<Finding> Findings { get; set; }
    }

    public class Finding
    {
        public string Id { get; set; }
        public string Severity { get; set; }
        public string Title { get; set; }
    }

    public class AttackGraph
    {
        public List<GraphNode> Nodes { get; set; }
        public List<GraphEdge> Edges { get; set; }
    }

    public class GraphNode
    {
        public string Id { get; set; }
        public string Type { get; set; }
    }

    public class GraphEdge
    {
        public string From { get; set; }
        public string To { get; set; }
    }

    public class SBOM
    {
        public string Format { get; set; }
        public string Content { get; set; }
    }
}
