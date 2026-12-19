import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Database, RefreshCw, Scan, TrendingUp } from 'lucide-react';

export default function SupplyChain() {
  const [risks, setRisks] = useState<any[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    loadRisks();
  }, []);

  const loadRisks = async () => {
    setIsLoading(true);
    // Mock data for now
    setRisks([
      { id: '1', component: 'lodash', version: '4.17.21', risk: 'high', type: 'vulnerability', cve: 'CVE-2021-23337' },
      { id: '2', component: 'axios', version: '0.24.0', risk: 'medium', type: 'outdated', cve: null },
      { id: '3', component: 'moment', version: '2.29.1', risk: 'low', type: 'deprecated', cve: null },
    ]);
    setIsLoading(false);
  };

  return (
    <div className="p-8 relative">
      <div className="mb-8">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-3 rounded-xl bg-gradient-to-br from-primary to-purple-600 animate-pulse-glow">
            <Database className="h-6 w-6 text-white" />
          </div>
          <div>
            <h1 className="text-4xl font-bold text-gradient">Supply Chain Security</h1>
            <p className="text-muted-foreground">Analyze and secure your software supply chain</p>
          </div>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-4 mb-8">
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">156</div>
            <div className="text-xs text-muted-foreground">Dependencies</div>
          </CardContent>
        </Card>
        <Card className="glass-strong bg-gradient-to-br from-red-500/20 to-red-600/20 border-red-500/50">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-red-500">{risks.filter(r => r.risk === 'high').length}</div>
            <div className="text-xs text-muted-foreground">High Risk</div>
          </CardContent>
        </Card>
        <Card className="glass-strong bg-gradient-to-br from-orange-500/20 to-orange-600/20 border-orange-500/50">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-orange-500">{risks.filter(r => r.risk === 'medium').length}</div>
            <div className="text-xs text-muted-foreground">Medium Risk</div>
          </CardContent>
        </Card>
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">A+</div>
            <div className="text-xs text-muted-foreground">Supply Chain Grade</div>
          </CardContent>
        </Card>
      </div>

      <Card className="glass-strong">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <TrendingUp className="h-5 w-5 text-primary" />
            Supply Chain Risks
            <Button variant="outline" size="sm" className="ml-auto gap-2" onClick={loadRisks}>
              <RefreshCw className="h-4 w-4" />
              Refresh
            </Button>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-muted-foreground">Loading supply chain risks...</div>
          ) : risks.length === 0 ? (
            <div className="text-center py-12 text-muted-foreground">
              <Database className="h-16 w-16 mx-auto mb-4 opacity-50" />
              <div>No supply chain risks detected. Your dependencies are secure!</div>
            </div>
          ) : (
            <div className="space-y-4">
              {risks.map((risk) => (
                <div key={risk.id} className="p-4 rounded-xl bg-card/50 border border-border/50 hover:border-primary/50 transition-colors">
                  <div className="flex items-start justify-between mb-2">
                    <div className="flex-1">
                      <div className="flex items-center gap-2 mb-1">
                        <div className="font-medium">{risk.component}</div>
                        <Badge variant="outline">{risk.version}</Badge>
                        <Badge variant={risk.risk === 'high' ? 'destructive' : risk.risk === 'medium' ? 'outline' : 'secondary'}>
                          {risk.risk}
                        </Badge>
                      </div>
                      <div className="flex items-center gap-2 text-sm text-muted-foreground">
                        <span>{risk.type}</span>
                        {risk.cve && (
                          <Badge variant="destructive" className="text-xs">{risk.cve}</Badge>
                        )}
                      </div>
                    </div>
                    <Button variant="outline" size="sm" className="gap-1">
                      <Scan className="h-4 w-4" />
                      Analyze
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
