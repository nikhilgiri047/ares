/**
 * ARES Java SDK - Java client library for ARES.
 * World-first: Java SDK with attack graph correlation.
 */

package com.ares.sdk;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import com.fasterxml.jackson.databind.ObjectMapper;

public class ARESClient {
    private final String apiKey;
    private final String baseUrl;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    /**
     * Create ARES client.
     * @param apiKey API key
     * @param baseUrl Base URL
     */
    public ARESClient(String apiKey, String baseUrl) {
        this.apiKey = apiKey;
        this.baseUrl = baseUrl != null ? baseUrl : "https://api.ares-platform.com";
        this.httpClient = HttpClient.newHttpClient();
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Scan a repository.
     * @param repoUrl Repository URL
     * @param branch Branch name
     * @return Scan result
     * @throws IOException if request fails
     * @throws InterruptedException if request is interrupted
     */
    public ScanResult scanRepository(String repoUrl, String branch) 
            throws IOException, InterruptedException {
        String body = String.format("{\"repo_url\":\"%s\",\"branch\":\"%s\"}", repoUrl, branch);
        HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create(baseUrl + "/api/v1/scanner/scan"))
            .header("Authorization", "Bearer " + apiKey)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build();

        HttpResponse<String> response = httpClient.send(request, 
            HttpResponse.BodyHandlers.ofString());
        return objectMapper.readValue(response.body(), ScanResult.class);
    }

    /**
     * Get scan results.
     * @param scanId Scan ID
     * @return Scan results
     * @throws IOException if request fails
     * @throws InterruptedException if request is interrupted
     */
    public ScanResult getScanResults(String scanId) 
            throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create(baseUrl + "/api/v1/scanner/scan/" + scanId))
            .header("Authorization", "Bearer " + apiKey)
            .GET()
            .build();

        HttpResponse<String> response = httpClient.send(request, 
            HttpResponse.BodyHandlers.ofString());
        return objectMapper.readValue(response.body(), ScanResult.class);
    }

    /**
     * Get findings.
     * @param limit Maximum number of results
     * @param severity Optional severity filter
     * @return List of findings
     * @throws IOException if request fails
     * @throws InterruptedException if request is interrupted
     */
    public List<Finding> getFindings(int limit, String severity) 
            throws IOException, InterruptedException {
        String url = baseUrl + "/api/v1/vuln-management/findings?limit=" + limit;
        if (severity != null) {
            url += "&severity=" + severity;
        }

        HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .header("Authorization", "Bearer " + apiKey)
            .GET()
            .build();

        HttpResponse<String> response = httpClient.send(request, 
            HttpResponse.BodyHandlers.ofString());
        return objectMapper.readValue(response.body(), 
            objectMapper.getTypeFactory().constructCollectionType(List.class, Finding.class));
    }

    /**
     * Get attack graph for a finding.
     * @param findingId Finding ID
     * @return Attack graph
     * @throws IOException if request fails
     * @throws InterruptedException if request is interrupted
     */
    public AttackGraph getAttackGraph(String findingId) 
            throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create(baseUrl + "/api/v1/attack-graph/" + findingId))
            .header("Authorization", "Bearer " + apiKey)
            .GET()
            .build();

        HttpResponse<String> response = httpClient.send(request, 
            HttpResponse.BodyHandlers.ofString());
        return objectMapper.readValue(response.body(), AttackGraph.class);
    }
}
