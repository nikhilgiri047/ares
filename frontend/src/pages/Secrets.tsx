import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Search } from 'lucide-react';
import { api, Finding } from '@/lib/api';

export default function Secrets() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    loadSecretFindings();
  }, []);

  const loadSecretFindings = async () => {
    setIsLoading(true);
    try {
      const response = await api.getSecretFindings();
      if (response.data) {
        setFindings(response.data.findings || []);
      }
    } catch (err) {
      console.error('Failed to load secret findings');
    } finally {
      setIsLoading(false);
    }
  };

  const filteredFindings = findings.filter(finding =>
    finding.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
    finding.location.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Secrets Detection</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <Input
              placeholder="Search secrets..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="pl-10 bg-slate-800 border-slate-700 text-white placeholder:text-slate-500"
            />
          </div>
          {isLoading ? (
            <div className="text-center py-12 text-slate-400">Loading secret findings...</div>
          ) : (
            <div className="space-y-3">
              {filteredFindings.map((finding) => (
                <div key={finding.id} className="p-4 rounded-lg bg-slate-800 border border-slate-700">
                  <div className="flex items-start justify-between mb-2">
                    <div className="font-medium text-white">{finding.title}</div>
                    <Badge className={`${
                      finding.severity === 'critical' ? 'bg-red-600 text-white' :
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
