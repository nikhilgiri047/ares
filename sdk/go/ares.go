// ARES Go SDK - Go client library for ARES.
// World-first: Go SDK with attack graph correlation.

package ares

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
)

// Client represents the ARES API client
type Client struct {
	apiKey  string
	baseURL string
	client  *http.Client
}

// NewClient creates a new ARES client
func NewClient(apiKey string, baseURL string) *Client {
	if baseURL == "" {
		baseURL = "https://api.ares-platform.com"
	}
	return &Client{
		apiKey:  apiKey,
		baseURL: baseURL,
		client:  &http.Client{},
	}
}

// ScanRequest represents a scan request
type ScanRequest struct {
	RepoURL string `json:"repo_url"`
	Branch  string `json:"branch"`
}

// ScanResult represents a scan result
type ScanResult struct {
	ScanID   string `json:"scan_id"`
	Status   string `json:"status"`
	Findings []struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
		Title    string `json:"title"`
	} `json:"findings"`
}

// ScanRepository scans a repository
func (c *Client) ScanRepository(repoURL string, branch string) (*ScanResult, error) {
	req := ScanRequest{RepoURL: repoURL, Branch: branch}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequest("POST", c.baseURL+"/api/v1/scanner/scan", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result ScanResult
	err = json.NewDecoder(resp.Body).Decode(&result)
	return &result, err
}

// GetScanResults gets scan results
func (c *Client) GetScanResults(scanID string) (*ScanResult, error) {
	req, err := http.NewRequest("GET", c.baseURL+"/api/v1/scanner/scan/"+scanID, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result ScanResult
	err = json.NewDecoder(resp.Body).Decode(&result)
	return &result, err
}

// Finding represents a security finding
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
}

// GetFindings gets findings
func (c *Client) GetFindings(limit int, severity string) ([]Finding, error) {
	url := fmt.Sprintf("%s/api/v1/vuln-management/findings?limit=%d", c.baseURL, limit)
	if severity != "" {
		url += "&severity=" + severity
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var findings []Finding
	err = json.NewDecoder(resp.Body).Decode(&findings)
	return findings, err
}

// AttackGraph represents an attack graph
type AttackGraph struct {
	Nodes []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"nodes"`
	Edges []struct {
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"edges"`
}

// GetAttackGraph gets attack graph for a finding
func (c *Client) GetAttackGraph(findingID string) (*AttackGraph, error) {
	req, err := http.NewRequest("GET", c.baseURL+"/api/v1/attack-graph/"+findingID, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var graph AttackGraph
	err = json.NewDecoder(resp.Body).Decode(&graph)
	return &graph, err
}
