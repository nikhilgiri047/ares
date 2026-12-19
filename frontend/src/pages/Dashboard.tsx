import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Shield, AlertTriangle, CheckCircle } from 'lucide-react';
import { api, Scan, Finding } from '@/lib/api';

export default function Dashboard() {
  const [isLoading, setIsLoading] = useState(true);
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState<string | null>(null);
  
  useEffect(() => {
    loadDashboardData();
  }, []);

  const loadDashboardData = async () => {
    setIsLoading(true);
    setError(null);
    
    try {
      const [scansResponse, findingsResponse] = await Promise.all([
        api.getScans(),
        api.getFindings(),
      ]);

      if (scansResponse.data) {
        setScans(scansResponse.data.scans);
      }
      if (findingsResponse.data) {
        setFindings(findingsResponse.data.findings);
      }
    } catch (err) {
      setError('Failed to load dashboard data');
      console.error('Error loading dashboard:', err);
    } finally {
      setIsLoading(false);
    }
  };

  const criticalCount = findings.filter(f => f.severity === 'critical').length;

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="text-slate-400">Loading dashboard...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex items-center justify-center h-full">
        <div className="text-red-400">{error}</div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="bg-slate-900 border-slate-800">
          <CardContent className="p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Total Scans</p>
                <p className="text-2xl font-bold text-white">{scans.length}</p>
              </div>
              <div className="p-3 bg-blue-600/20 rounded-lg">
                <Shield className="h-6 w-6 text-blue-500" />
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-900 border-slate-800">
          <CardContent className="p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Total Findings</p>
                <p className="text-2xl font-bold text-white">{findings.length}</p>
              </div>
              <div className="p-3 bg-red-600/20 rounded-lg">
                <AlertTriangle className="h-6 w-6 text-red-500" />
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-900 border-slate-800">
          <CardContent className="p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Critical</p>
                <p className="text-2xl font-bold text-red-500">{criticalCount}</p>
              </div>
              <div className="p-3 bg-red-600/20 rounded-lg">
                <AlertTriangle className="h-6 w-6 text-red-500" />
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-slate-900 border-slate-800">
          <CardContent className="p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-slate-400">Fixed</p>
                <p className="text-2xl font-bold text-green-500">{findings.filter(f => f.status === 'fixed').length}</p>
              </div>
              <div className="p-3 bg-green-600/20 rounded-lg">
                <CheckCircle className="h-6 w-6 text-green-500" />
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Recent Scans */}
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Recent Scans</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {scans.length === 0 ? (
              <p className="text-slate-400 text-center py-8">No scans yet</p>
            ) : (
              scans.slice(0, 5).map((scan) => (
                <div key={scan.id} className="flex items-center justify-between p-3 bg-slate-800 rounded-lg">
                  <div>
                    <p className="text-white font-medium">{scan.repo || scan.target}</p>
                    <p className="text-sm text-slate-400">{scan.created_at ? new Date(scan.created_at).toLocaleDateString() : 'Unknown date'}</p>
                  </div>
                  <div className="flex items-center gap-4">
                    <span className="text-slate-400">{scan.findings} findings</span>
                    <span className={`px-2 py-1 rounded text-xs ${
                      scan.status === 'completed' ? 'bg-green-600/20 text-green-500' :
                      scan.status === 'running' ? 'bg-yellow-600/20 text-yellow-500' :
                      'bg-slate-700 text-slate-400'
                    }`}>
                      {scan.status}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>

      {/* Recent Findings */}
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Recent Findings</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {findings.length === 0 ? (
              <p className="text-slate-400 text-center py-8">No findings yet</p>
            ) : (
              findings.slice(0, 5).map((finding) => (
                <div key={finding.id} className="flex items-center justify-between p-3 bg-slate-800 rounded-lg">
                  <div className="flex-1">
                    <p className="text-white font-medium">{finding.title}</p>
                    <p className="text-sm text-slate-400">{finding.location}</p>
                  </div>
                  <span className={`px-2 py-1 rounded text-xs ${
                    finding.severity === 'critical' ? 'bg-red-600/20 text-red-500' :
                    finding.severity === 'high' ? 'bg-orange-600/20 text-orange-500' :
                    finding.severity === 'medium' ? 'bg-yellow-600/20 text-yellow-500' :
                    'bg-slate-700 text-slate-400'
                  }`}>
                    {finding.severity}
                  </span>
                </div>
              ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
