import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { api, Finding } from '@/lib/api';

export default function Remediation() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    loadFindings();
  }, []);

  const loadFindings = async () => {
    setIsLoading(true);
    try {
      const response = await api.getFindings();
      if (response.data) {
        setFindings(response.data.findings || []);
      }
    } catch (err) {
      console.error('Failed to load findings');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Remediation</CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-slate-400">Loading remediation data...</div>
          ) : (
            <div className="space-y-3">
              {findings.map((finding) => (
                <div key={finding.id} className="p-4 rounded-lg bg-slate-800 border border-slate-700">
                  <div className="flex items-start justify-between mb-2">
                    <div className="font-medium text-white">{finding.title}</div>
                    <Badge className={`${
                      finding.severity === 'critical' ? 'bg-red-600 text-white' :
                      finding.severity === 'high' ? 'bg-orange-600 text-white' :
                      'bg-slate-600 text-white'
                    }`}>
                      {finding.severity}
                    </Badge>
                  </div>
                  <div className="text-sm text-slate-400">{finding.location}</div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
