import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Link2, Shield, RefreshCw, CheckCircle, AlertCircle } from 'lucide-react';

export default function Evidence() {
  const [evidence, setEvidence] = useState<any[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    loadEvidence();
  }, []);

  const loadEvidence = async () => {
    setIsLoading(true);
    // Mock data for now
    setEvidence([
      { id: '1', scanId: 'scan-123', type: 'finding', hash: 'a1b2c3d4...', verified: true, timestamp: '2024-01-15T10:30:00Z' },
      { id: '2', scanId: 'scan-123', type: 'remediation', hash: 'e5f6g7h8...', verified: true, timestamp: '2024-01-15T11:00:00Z' },
      { id: '3', scanId: 'scan-456', type: 'finding', hash: 'i9j0k1l2...', verified: false, timestamp: '2024-01-15T12:00:00Z' },
    ]);
    setIsLoading(false);
  };

  return (
    <div className="p-8 relative">
      <div className="mb-8">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-3 rounded-xl bg-gradient-to-br from-primary to-purple-600 animate-pulse-glow">
            <Link2 className="h-6 w-6 text-white" />
          </div>
          <div>
            <h1 className="text-4xl font-bold text-gradient">Cryptographic Evidence Chain</h1>
            <p className="text-muted-foreground">Immutable audit trail with cryptographic verification</p>
          </div>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-3 mb-8">
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">{evidence.length}</div>
            <div className="text-xs text-muted-foreground">Evidence Items</div>
          </CardContent>
        </Card>
        <Card className="glass-strong bg-gradient-to-br from-green-500/20 to-green-600/20 border-green-500/50">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-green-500">{evidence.filter(e => e.verified).length}</div>
            <div className="text-xs text-muted-foreground">Verified</div>
          </CardContent>
        </Card>
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">100%</div>
            <div className="text-xs text-muted-foreground">Chain Integrity</div>
          </CardContent>
        </Card>
      </div>

      <Card className="glass-strong">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-primary" />
            Evidence Chain
            <Button variant="outline" size="sm" className="ml-auto gap-2" onClick={loadEvidence}>
              <RefreshCw className="h-4 w-4" />
              Refresh
            </Button>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-muted-foreground">Loading evidence chain...</div>
          ) : evidence.length === 0 ? (
            <div className="text-center py-12 text-muted-foreground">
              <Link2 className="h-16 w-16 mx-auto mb-4 opacity-50" />
              <div>No evidence found. Run a scan to generate evidence.</div>
            </div>
          ) : (
            <div className="space-y-3">
              {evidence.map((item) => (
                <div key={item.id} className="p-4 rounded-xl bg-card/50 border border-border/50 hover:border-primary/50 transition-colors">
                  <div className="flex items-start justify-between mb-2">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <Badge variant="outline">{item.type}</Badge>
                        <span className="text-sm text-muted-foreground">Scan: {item.scanId}</span>
                      </div>
                      <div className="text-sm font-mono text-muted-foreground">{item.hash}</div>
                      <div className="text-xs text-muted-foreground mt-1">{item.timestamp}</div>
                    </div>
                    <div className="flex items-center gap-2">
                      {item.verified ? (
                        <Badge variant="default" className="bg-green-500 gap-1">
                          <CheckCircle className="h-3 w-3" />
                          Verified
                        </Badge>
                      ) : (
                        <Badge variant="destructive" className="gap-1">
                          <AlertCircle className="h-3 w-3" />
                          Unverified
                        </Badge>
                      )}
                    </div>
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
