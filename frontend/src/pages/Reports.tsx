import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { FileText, Download, Calendar, Filter, Sparkles, Clock, BarChart3, FileSpreadsheet, FileJson, Image, ChevronRight, CheckCircle2, AlertCircle, Plus, Search, RefreshCw } from 'lucide-react';

export default function Reports() {
  const [selectedFormat, setSelectedFormat] = useState('pdf');
  const [reports, setReports] = useState<any[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadReports();
  }, []);

  const loadReports = async () => {
    setIsLoading(true);
    setError(null);

    try {
      // Note: Reports endpoint needs to be implemented in backend
      // For now, using mock data
      const mockReports = [
        { 
          id: 1, 
          name: 'Q4 2024 Security Executive Summary', 
          date: '2024-12-01', 
          format: 'PDF', 
          size: '2.4 MB',
          findings: 156,
          status: 'ready',
          generatedBy: 'System',
          schedule: 'Quarterly'
        },
        { 
          id: 2, 
          name: 'Monthly Vulnerability Assessment', 
          date: '2024-11-01', 
          format: 'HTML', 
          size: '1.8 MB',
          findings: 89,
          status: 'ready',
          generatedBy: 'admin@ares.security',
          schedule: 'Monthly'
        },
        { 
          id: 3, 
          name: 'Compliance Audit Report - SOC2', 
          date: '2024-10-15', 
          format: 'PDF', 
          size: '3.2 MB',
          findings: 45,
          status: 'ready',
          generatedBy: 'System',
          schedule: 'On-demand'
        },
      ];
      setReports(mockReports);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load reports');
      console.error('Error loading reports:', err);
    } finally {
      setIsLoading(false);
    }
  };

  const reportTemplates = [
    { name: 'Executive Summary', icon: BarChart3, description: 'High-level overview for stakeholders', color: 'from-blue-500/20 to-blue-600/20' },
    { name: 'Technical Deep Dive', icon: FileText, description: 'Detailed vulnerability analysis', color: 'from-purple-500/20 to-purple-600/20' },
    { name: 'Compliance Report', icon: CheckCircle2, description: 'SOC2, ISO 27001, PCI DSS', color: 'from-green-500/20 to-green-600/20' },
    { name: 'Risk Assessment', icon: AlertCircle, description: 'Risk matrix and mitigation', color: 'from-orange-500/20 to-orange-600/20' },
  ];

  const exportFormats = [
    { id: 'pdf', name: 'PDF Document', icon: FileText, description: 'Professional document format' },
    { id: 'html', name: 'HTML Report', icon: FileText, description: 'Interactive web report' },
    { id: 'xlsx', name: 'Excel Spreadsheet', icon: FileSpreadsheet, description: 'Data analysis ready' },
    { id: 'json', name: 'JSON Data', icon: FileJson, description: 'API integration format' },
    { id: 'png', name: 'PNG Charts', icon: Image, description: 'Visual charts only' },
  ];

  const scheduledReports = [
    { name: 'Weekly Security Scan', frequency: 'Every Monday 9:00 AM', nextRun: '2024-12-23 09:00', status: 'active' },
    { name: 'Monthly Executive Summary', frequency: '1st of month 8:00 AM', nextRun: '2025-01-01 08:00', status: 'active' },
    { name: 'Quarterly Compliance Audit', frequency: 'Every quarter', nextRun: '2025-01-01 00:00', status: 'active' },
  ];

  const getFormatIcon = (format: string) => {
    switch (format.toLowerCase()) {
      case 'pdf': return <FileText className="h-4 w-4" />;
      case 'html': return <FileText className="h-4 w-4" />;
      case 'xlsx': return <FileSpreadsheet className="h-4 w-4" />;
      case 'json': return <FileJson className="h-4 w-4" />;
      default: return <FileText className="h-4 w-4" />;
    }
  };

  return (
    <div className="p-8 relative">
      {/* Header */}
      <div className="mb-8">
        <div className="flex items-center justify-between mb-2">
          <div className="flex items-center gap-3">
            <div className="p-3 rounded-xl bg-gradient-to-br from-primary to-purple-600 animate-pulse-glow">
              <FileText className="h-6 w-6 text-white" />
            </div>
            <div>
              <h1 className="text-4xl font-bold text-gradient">Security Reports</h1>
              <p className="text-muted-foreground">Generate, manage, and export comprehensive security reports</p>
            </div>
          </div>
          <Button variant="outline" size="sm" onClick={loadReports} className="gap-2">
            <RefreshCw className="h-4 w-4" />
            Refresh
          </Button>
        </div>
        {error && (
          <div className="mt-4 p-3 rounded-lg bg-red-500/20 border border-red-500/50 text-red-500 text-sm">
            {error}
          </div>
        )}
      </div>

      {isLoading ? (
        <div className="flex items-center justify-center h-96">
          <div className="text-center">
            <RefreshCw className="h-8 w-8 text-primary animate-spin mx-auto mb-2" />
            <div className="text-sm text-muted-foreground">Loading reports...</div>
          </div>
        </div>
      ) : (
        <div>
          {/* Quick Stats */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4 mb-8">
            <Card className="glass-strong">
              <CardContent className="p-4">
                <div className="text-2xl font-bold text-gradient">{reports.length}</div>
                <div className="text-xs text-muted-foreground">Total Reports</div>
              </CardContent>
            </Card>
            <Card className="glass-strong">
              <CardContent className="p-4">
                <div className="text-2xl font-bold text-gradient">{reports.reduce((sum, r) => sum + r.findings, 0)}</div>
                <div className="text-xs text-muted-foreground">Total Findings</div>
              </CardContent>
            </Card>
            <Card className="glass-strong">
              <CardContent className="p-4">
                <div className="text-2xl font-bold text-gradient">{scheduledReports.length}</div>
                <div className="text-xs text-muted-foreground">Scheduled Reports</div>
              </CardContent>
            </Card>
            <Card className="glass-strong">
              <CardContent className="p-4">
                <div className="text-2xl font-bold text-gradient">12.4 GB</div>
                <div className="text-xs text-muted-foreground">Storage Used</div>
              </CardContent>
            </Card>
          </div>

          {/* Report Templates */}
          <Card className="glass-strong mb-8">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <div className="p-2 rounded-lg bg-primary/10">
                  <Sparkles className="h-5 w-5 text-primary" />
                </div>
                Quick Generate
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {reportTemplates.map((template) => {
                  const Icon = template.icon;
                  return (
                    <button key={template.name} className="group relative overflow-hidden rounded-xl border transition-all duration-300 hover:scale-[1.02]">
                      <div className={`absolute inset-0 bg-gradient-to-br ${template.color}`} />
                      <Card className="relative glass-strong">
                        <CardContent className="p-4">
                          <div className="flex items-center gap-3 mb-2">
                            <div className="p-2 rounded-lg bg-primary/10">
                              <Icon className="h-5 w-5 text-primary" />
                            </div>
                            <span className="font-semibold">{template.name}</span>
                          </div>
                          <p className="text-xs text-muted-foreground">{template.description}</p>
                          <div className="mt-3 flex items-center text-xs text-primary opacity-0 group-hover:opacity-100 transition-opacity">
                            Generate <ChevronRight className="h-3 w-3 ml-1" />
                          </div>
                        </CardContent>
                      </Card>
                    </button>
                  );
                })}
              </div>
            </CardContent>
          </Card>

          <div className="grid gap-6 lg:grid-cols-3">
            {/* Report Generator */}
            <Card className="glass-strong lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <div className="p-2 rounded-lg bg-primary/10">
                    <Plus className="h-5 w-5 text-primary" />
              </div>
              Generate Custom Report
            </CardTitle>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <Label className="text-sm font-medium">Report Name</Label>
                  <Input placeholder="Enter report name" className="bg-card/50 border-border/50" />
                </div>
                <div className="space-y-2">
                  <Label className="text-sm font-medium">Date Range</Label>
                  <select className="w-full bg-card/50 border border-border/50 rounded-lg px-3 py-2 text-sm">
                    <option value="7d">Last 7 days</option>
                    <option value="30d" selected>Last 30 days</option>
                    <option value="90d">Last 90 days</option>
                    <option value="1y">Last year</option>
                    <option value="custom">Custom range</option>
                  </select>
                </div>
              </div>

              <div className="space-y-2">
                <Label className="text-sm font-medium">Export Format</Label>
                <div className="grid gap-3 sm:grid-cols-3">
                  {exportFormats.map((format) => {
                    const Icon = format.icon;
                    return (
                      <button
                        key={format.id}
                        onClick={() => setSelectedFormat(format.id)}
                        className={`p-4 rounded-xl border transition-all duration-300 ${
                          selectedFormat === format.id
                            ? 'bg-gradient-to-br from-primary/20 to-purple-500/20 border-primary/50'
                            : 'bg-card/30 border-border/50 hover:border-primary/30'
                        }`}
                      >
                        <div className="flex flex-col items-center gap-2">
                          <Icon className={`h-6 w-6 ${selectedFormat === format.id ? 'text-primary' : 'text-muted-foreground'}`} />
                          <span className={`text-sm font-medium ${selectedFormat === format.id ? 'text-primary' : 'text-muted-foreground'}`}>
                            {format.name}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="space-y-2">
                <Label className="text-sm font-medium">Include Sections</Label>
                <div className="grid gap-2 sm:grid-cols-2">
                  {['Executive Summary', 'Vulnerability Details', 'Risk Assessment', 'Remediation Recommendations', 'Attack Graph', 'Compliance Status'].map((section) => (
                    <label key={section} className="flex items-center gap-2 p-3 rounded-lg bg-card/50 border border-border/50 cursor-pointer hover:border-primary/30 transition-colors">
                      <input type="checkbox" defaultChecked={section !== 'Attack Graph'} className="rounded" />
                      <span className="text-sm">{section}</span>
                    </label>
                  ))}
                </div>
              </div>

              <Button className="w-full group relative overflow-hidden h-12">
                <div className="absolute inset-0 bg-gradient-to-r from-primary/0 via-primary/20 to-primary/0 translate-x-[-100%] group-hover:translate-x-[100%] transition-transform duration-700" />
                <div className="relative flex items-center justify-center gap-2">
                  <Sparkles className="h-5 w-5" />
                  Generate Report
                </div>
              </Button>
            </CardContent>
          </Card>

          {/* Scheduled Reports */}
          <Card className="glass-strong">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <div className="p-2 rounded-lg bg-primary/10">
                  <Clock className="h-5 w-5 text-primary" />
                </div>
                Scheduled Reports
            </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {scheduledReports.map((report, index) => (
                <div key={index} className="p-4 rounded-xl bg-card/50 border border-border/50">
                  <div className="flex items-start justify-between mb-2">
                    <div className="font-medium text-sm">{report.name}</div>
                    <div className="w-2 h-2 bg-green-500 rounded-full animate-pulse" />
                  </div>
                  <div className="text-xs text-muted-foreground mb-2">{report.frequency}</div>
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-muted-foreground">Next: {report.nextRun}</span>
                    <Button variant="ghost" size="sm" className="h-6 text-xs">
                      Edit
                    </Button>
                  </div>
                </div>
              ))}
              <Button variant="outline" className="w-full">
                <Plus className="h-4 w-4 mr-2" />
                Add Schedule
              </Button>
            </CardContent>
          </Card>
        </div>

        {/* Generated Reports */}
        <Card className="glass-strong mt-8">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <div className="p-2 rounded-lg bg-primary/10">
                <FileText className="h-5 w-5 text-primary" />
              </div>
              Generated Reports
              <Badge variant="outline" className="ml-auto">{reports.length} reports</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent>
            {/* Search and Filter */}
            <div className="flex flex-col sm:flex-row gap-4 mb-6">
              <div className="flex-1 relative">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search reports..."
                  className="pl-10 bg-card/50 border-border/50"
                />
              </div>
              <Button variant="outline" className="gap-2">
                <Filter className="h-4 w-4" />
                Filter
              </Button>
            </div>

            {/* Reports List */}
            <div className="space-y-4">
              {reports.map((report) => (
                <div key={report.id} className="group relative overflow-hidden rounded-xl border transition-all duration-300 hover:scale-[1.01]">
                  <div className="absolute inset-0 bg-gradient-to-r from-primary/0 via-primary/5 to-primary/0 translate-x-[-100%] group-hover:translate-x-[100%] transition-transform duration-700" />
                  <Card className="relative glass-strong">
                    <CardContent className="p-6">
                      <div className="flex items-start justify-between mb-4">
                        <div className="flex-1">
                          <div className="flex items-center gap-3 mb-2">
                            <div className="p-2 rounded-lg bg-primary/10">
                              {getFormatIcon(report.format)}
                            </div>
                            <div>
                              <h3 className="font-semibold text-lg">{report.name}</h3>
                              <div className="flex items-center gap-2 text-sm text-muted-foreground mt-1">
                                <Calendar className="h-3 w-3" />
                                {report.date}
                                <span>•</span>
                                <span>{report.size}</span>
                                <span>•</span>
                                <span>{report.findings} findings</span>
                              </div>
                            </div>
                          </div>
                          <div className="flex items-center gap-4 text-sm text-muted-foreground">
                            <span>Generated by {report.generatedBy}</span>
                            <span>•</span>
                            <span>{report.schedule}</span>
                          </div>
                        </div>
                        <div className="flex flex-col items-center gap-2 ml-4">
                          <Badge variant="outline" className="text-xs">{report.format}</Badge>
                          {report.status === 'generating' ? (
                            <Badge variant="outline" className="text-xs animate-pulse">Generating...</Badge>
                          ) : (
                            <div className="flex items-center gap-1 text-xs text-green-500">
                              <CheckCircle2 className="h-3 w-3" />
                              Ready
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center justify-between mt-4 pt-4 border-t border-border/50">
                        <div className="flex gap-2">
                          <Button variant="outline" size="sm" className="gap-2">
                            <Download className="h-4 w-4" />
                            Download
                          </Button>
                          <Button variant="outline" size="sm">
                            Preview
                          </Button>
                        </div>
                        <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive">
                          Delete
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
        </div>
      )}
    </div>
  );
}
