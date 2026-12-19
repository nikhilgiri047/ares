import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Cloud as CloudIcon, Scan, RefreshCw, Server, Database as DB, Lock } from 'lucide-react';

export default function Cloud() {
  const [assets, setAssets] = useState<any[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    loadAssets();
  }, []);

  const loadAssets = async () => {
    setIsLoading(true);
    // Mock data for now
    setAssets([
      { id: '1', name: 'production-web-1', type: 'ec2', provider: 'aws', status: 'secure', lastScan: '2 hours ago' },
      { id: '2', name: 'staging-db', type: 'rds', provider: 'aws', status: 'vulnerable', lastScan: '5 hours ago' },
      { id: '3', name: 'api-cluster', type: 'gke', provider: 'gcp', status: 'secure', lastScan: '1 day ago' },
      { id: '4', name: 'backup-storage', type: 'storage', provider: 'azure', status: 'secure', lastScan: '3 days ago' },
    ]);
    setIsLoading(false);
  };

  return (
    <div className="p-8 relative">
      <div className="mb-8">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-3 rounded-xl bg-gradient-to-br from-primary to-purple-600 animate-pulse-glow">
            <CloudIcon className="h-6 w-6 text-white" />
          </div>
          <div>
            <h1 className="text-4xl font-bold text-gradient">Cloud Security</h1>
            <p className="text-muted-foreground">Monitor and secure cloud infrastructure across providers</p>
          </div>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-4 mb-8">
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">{assets.length}</div>
            <div className="text-xs text-muted-foreground">Cloud Assets</div>
          </CardContent>
        </Card>
        <Card className="glass-strong bg-gradient-to-br from-red-500/20 to-red-600/20 border-red-500/50">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-red-500">1</div>
            <div className="text-xs text-muted-foreground">Vulnerable</div>
          </CardContent>
        </Card>
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">3</div>
            <div className="text-xs text-muted-foreground">Providers</div>
          </CardContent>
        </Card>
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">AWS</div>
            <div className="text-xs text-muted-foreground">Primary</div>
          </CardContent>
        </Card>
      </div>

      <Card className="glass-strong">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <CloudIcon className="h-5 w-5 text-primary" />
            Cloud Assets
            <Button variant="outline" size="sm" className="ml-auto gap-2" onClick={loadAssets}>
              <RefreshCw className="h-4 w-4" />
              Refresh
            </Button>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-muted-foreground">Loading cloud assets...</div>
          ) : assets.length === 0 ? (
            <div className="text-center py-12 text-muted-foreground">
              <CloudIcon className="h-16 w-16 mx-auto mb-4 opacity-50" />
              <div>No cloud assets found. Connect a cloud provider to get started.</div>
            </div>
          ) : (
            <div className="space-y-4">
              {assets.map((asset) => (
                <div key={asset.id} className="p-4 rounded-xl bg-card/50 border border-border/50 hover:border-primary/50 transition-colors">
                  <div className="flex items-start justify-between mb-3">
                    <div className="flex items-center gap-3">
                      <div className="p-2 rounded-lg bg-primary/10">
                        {asset.type === 'ec2' || asset.type === 'gke' ? (
                          <Server className="h-5 w-5 text-primary" />
                        ) : asset.type === 'rds' || asset.type === 'storage' ? (
                          <DB className="h-5 w-5 text-primary" />
                        ) : (
                          <Lock className="h-5 w-5 text-primary" />
                        )}
                      </div>
                      <div>
                        <div className="font-medium">{asset.name}</div>
                        <div className="text-sm text-muted-foreground">{asset.provider.toUpperCase()} • {asset.type.toUpperCase()}</div>
                      </div>
                    </div>
                    <Badge variant={asset.status === 'secure' ? 'default' : 'destructive'}>
                      {asset.status}
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between">
                    <div className="text-sm text-muted-foreground">Last scan: {asset.lastScan}</div>
                    <Button variant="outline" size="sm" className="gap-1">
                      <Scan className="h-4 w-4" />
                      Scan Now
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
