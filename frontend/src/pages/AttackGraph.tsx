import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Network } from 'lucide-react';

export default function AttackGraph() {
  const [isLoading, setIsLoading] = useState(true);
  const [graphData, setGraphData] = useState<any>({ nodes: [], edges: [] });

  useEffect(() => {
    loadAttackGraph();
  }, []);

  const loadAttackGraph = async () => {
    setIsLoading(true);
    try {
      const mockData = {
        nodes: [
          { id: 'n1', label: 'SQL Injection', severity: 'critical' },
          { id: 'n2', label: 'XSS', severity: 'high' },
          { id: 'n3', label: 'Auth Bypass', severity: 'critical' },
        ],
        edges: [
          { from: 'n1', to: 'n2' },
          { from: 'n1', to: 'n3' },
        ],
      };
      setGraphData(mockData);
    } catch (err) {
      console.error('Failed to load attack graph');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Attack Graph</CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-slate-400">Loading attack graph...</div>
          ) : (
            <div className="text-center py-12 text-slate-400">
              <Network className="h-16 w-16 mx-auto mb-4 opacity-50" />
              <p>Attack graph visualization</p>
              <p className="text-sm mt-2">Nodes: {graphData.nodes.length} | Edges: {graphData.edges.length}</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
