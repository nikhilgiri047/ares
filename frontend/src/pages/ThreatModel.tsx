import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { api, type ThreatModel } from '@/lib/api';

export default function ThreatModel() {
  const [models, setModels] = useState<ThreatModel[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    loadThreatModels();
  }, []);

  const loadThreatModels = async () => {
    setIsLoading(true);
    try {
      const response = await api.getThreatModels();
      if (response.data) {
        setModels(response.data.models || []);
      }
    } catch (err) {
      console.error('Failed to load threat models');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Threat Modeling</CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-slate-400">Loading threat models...</div>
          ) : (
            <div className="space-y-3">
              {models.map((model) => (
                <div key={model.id} className="p-4 rounded-lg bg-slate-800 border border-slate-700">
                  <div className="font-medium text-white">Model ID: {model.id.slice(0, 8)}</div>
                  <div className="text-sm text-slate-400 mt-1">Scan ID: {model.scan_id}</div>
                  <div className="text-sm text-slate-400 mt-1">Risk Score: {model.risk_score || 'N/A'}</div>
                  {model.created_at && (
                    <div className="text-sm text-slate-400 mt-1">Created: {model.created_at}</div>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
