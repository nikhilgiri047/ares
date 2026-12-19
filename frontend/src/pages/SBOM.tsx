import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Search } from 'lucide-react';
import { api, type SBOM } from '@/lib/api';

export default function SBOM() {
  const [sboms, setSboms] = useState<SBOM[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');

  useEffect(() => {
    loadSBOMs();
  }, []);

  const loadSBOMs = async () => {
    setIsLoading(true);
    try {
      const response = await api.getSBOMs();
      if (response.data) {
        setSboms(response.data.sboms || []);
      }
    } catch (err) {
      console.error('Failed to load SBOMs');
    } finally {
      setIsLoading(false);
    }
  };

  const filteredSboms = sboms.filter(sbom =>
    sbom.component_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
    sbom.version.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Software Bill of Materials (SBOM)</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <Input
              placeholder="Search components..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="pl-10 bg-slate-800 border-slate-700 text-white placeholder:text-slate-500"
            />
          </div>
          {isLoading ? (
            <div className="text-center py-12 text-slate-400">Loading SBOMs...</div>
          ) : (
            <div className="space-y-3">
              {filteredSboms.map((sbom) => (
                <div key={sbom.id} className="p-4 rounded-lg bg-slate-800 border border-slate-700">
                  <div className="flex items-start justify-between mb-2">
                    <div className="font-medium text-white">{sbom.component_name}</div>
                    <Badge variant="outline" className="border-slate-700 text-slate-300">{sbom.version}</Badge>
                  </div>
                  <div className="text-sm text-slate-400">Supplier: {sbom.supplier}</div>
                  {sbom.vulnerabilities && sbom.vulnerabilities.length > 0 && (
                    <div className="text-sm text-red-400 mt-1">Vulnerabilities: {sbom.vulnerabilities.length}</div>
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
