import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { api, type RiskAssessment } from '@/lib/api';

export default function Risk() {
  const [assessments, setAssessments] = useState<RiskAssessment[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    loadAssessments();
  }, []);

  const loadAssessments = async () => {
    setIsLoading(true);
    try {
      const response = await api.getRiskAssessments();
      if (response.data) {
        setAssessments(response.data.assessments || []);
      }
    } catch (err) {
      console.error('Failed to load risk assessments');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Risk Management</CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-slate-400">Loading risk assessments...</div>
          ) : (
            <div className="space-y-3">
              {assessments.map((assessment) => (
                <div key={assessment.id} className="p-4 rounded-lg bg-slate-800 border border-slate-700">
                  <div className="flex items-start justify-between mb-2">
                    <div className="font-medium text-white">{assessment.asset}</div>
                    <Badge className={`${
                      assessment.risk_level === 'critical' ? 'bg-red-600 text-white' :
                      assessment.risk_level === 'high' ? 'bg-orange-600 text-white' :
                      assessment.risk_level === 'medium' ? 'bg-yellow-600 text-white' :
                      'bg-slate-600 text-white'
                    }`}>
                      {assessment.risk_level}
                    </Badge>
                  </div>
                  <div className="text-sm text-slate-400">Score: {assessment.score}</div>
                  {assessment.mitigation && (
                    <div className="text-sm text-slate-400 mt-1">Mitigation: {assessment.mitigation}</div>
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
