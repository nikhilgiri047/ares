import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { api, type ComplianceReport } from '@/lib/api';

export default function Compliance() {
  const [reports, setReports] = useState<ComplianceReport[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    loadComplianceReports();
  }, []);

  const loadComplianceReports = async () => {
    setIsLoading(true);
    try {
      const response = await api.getComplianceReports();
      if (response.data) {
        setReports(response.data.reports || []);
      }
    } catch (err) {
      console.error('Failed to load compliance reports');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Compliance Management</CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-slate-400">Loading compliance reports...</div>
          ) : (
            <div className="space-y-3">
              {reports.map((report) => (
                <div key={report.id} className="p-4 rounded-lg bg-slate-800 border border-slate-700">
                  <div className="flex items-start justify-between mb-2">
                    <div className="font-medium text-white">{report.framework}</div>
                    <Badge className={`${
                      report.status === 'compliant' ? 'bg-green-600 text-white' :
                      report.status === 'partial' ? 'bg-yellow-600 text-white' :
                      'bg-slate-600 text-white'
                    }`}>
                      {report.status}
                    </Badge>
                  </div>
                  <div className="text-sm text-slate-400">Score: {report.score}%</div>
                  <div className="text-sm text-slate-400">Last Assessed: {report.last_assessed}</div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
