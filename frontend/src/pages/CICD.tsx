import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { GitBranch } from 'lucide-react';

export default function CICD() {
  const [integrations, setIntegrations] = useState<any[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    loadIntegrations();
  }, []);

  const loadIntegrations = async () => {
    setIsLoading(true);
    setIntegrations([
      { id: '1', name: 'GitHub Actions', platform: 'github', status: 'active', last_run: '2 hours ago', scans: 45 },
      { id: '2', name: 'GitLab CI', platform: 'gitlab', status: 'active', last_run: '5 hours ago', scans: 32 },
      { id: '3', name: 'Jenkins', platform: 'jenkins', status: 'inactive', last_run: '1 day ago', scans: 18 },
    ]);
    setIsLoading(false);
  };

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">CI/CD Integration</CardTitle>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-slate-400">Loading integrations...</div>
          ) : (
            <div className="space-y-3">
              {integrations.map((integration) => (
                <div key={integration.id} className="p-4 rounded-lg bg-slate-800 border border-slate-700">
                  <div className="flex items-start justify-between mb-2">
                    <div className="font-medium text-white">{integration.name}</div>
                    <Badge className={`${
                      integration.status === 'active' ? 'bg-green-600 text-white' :
                      'bg-slate-600 text-white'
                    }`}>
                      {integration.status}
                    </Badge>
                  </div>
                  <div className="text-sm text-slate-400">Platform: {integration.platform}</div>
                  <div className="text-sm text-slate-400">Last run: {integration.last_run}</div>
                  <div className="text-sm text-slate-400">Scans: {integration.scans}</div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
          </CardContent>
        </Card>
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">95</div>
            <div className="text-xs text-muted-foreground">Total Scans</div>
          </CardContent>
        </Card>
        <Card className="glass-strong">
          <CardContent className="p-4">
            <div className="text-2xl font-bold text-gradient">0</div>
            <div className="text-xs text-muted-foreground">Failed</div>
          </CardContent>
        </Card>
      </div>

      <Card className="glass-strong mb-8">
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle className="flex items-center gap-2">
              <GitBranch className="h-5 w-5 text-primary" />
              Pipeline Integrations
            </CardTitle>
            <Button className="gap-2">
              <Plus className="h-4 w-4" />
              Add Integration
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="text-center py-12 text-muted-foreground">Loading integrations...</div>
          ) : integrations.length === 0 ? (
            <div className="text-center py-12 text-muted-foreground">
              <GitBranch className="h-16 w-16 mx-auto mb-4 opacity-50" />
              <div>No CI/CD integrations configured. Add one to get started.</div>
            </div>
          ) : (
            <div className="space-y-4">
              {integrations.map((integration) => (
                <div key={integration.id} className="p-4 rounded-xl bg-card/50 border border-border/50 hover:border-primary/50 transition-colors">
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-3">
                      <div className="p-2 rounded-lg bg-primary/10">
                        <GitBranch className="h-5 w-5 text-primary" />
                      </div>
                      <div>
                        <div className="font-medium">{integration.name}</div>
                        <div className="text-sm text-muted-foreground">Last run: {integration.last_run}</div>
                      </div>
                    </div>
                    <Badge variant={integration.status === 'active' ? 'default' : 'secondary'}>
                      {integration.status}
                    </Badge>
                  </div>
                  <div className="flex items-center justify-between">
                    <div className="text-sm text-muted-foreground">{integration.scans} scans executed</div>
                    <div className="flex gap-2">
                      <Button variant="outline" size="sm" className="gap-1">
                        <Settings className="h-4 w-4" />
                        Configure
                      </Button>
                      {integration.status === 'active' ? (
                        <Button variant="outline" size="sm" className="gap-1">
                          <Pause className="h-4 w-4" />
                          Pause
                        </Button>
                      ) : (
                        <Button variant="outline" size="sm" className="gap-1">
                          <Play className="h-4 w-4" />
                          Activate
                        </Button>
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
