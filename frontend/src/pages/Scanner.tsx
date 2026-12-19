import { useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Loader2, Globe, Code, Database, FileCode, Key, CheckCircle2 } from 'lucide-react';
import { api } from '@/lib/api';

export default function Scanner() {
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [currentPhase, setCurrentPhase] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [scanTypes, setScanTypes] = useState(['sast', 'dependency']);
  const [scanComplete, setScanComplete] = useState(false);
  const [scanResults, setScanResults] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  const scanPhases = [
    { name: 'Cloning repository', icon: Globe },
    { name: 'Analyzing source code', icon: Code },
    { name: 'Checking dependencies', icon: Database },
    { name: 'Scanning for secrets', icon: Key },
    { name: 'Building attack graph', icon: CheckCircle2 },
    { name: 'Finalizing report', icon: CheckCircle2 },
  ];

  const scanTypeDetails = {
    sast: { icon: Code, description: 'Static Application Security Testing' },
    dependency: { icon: Database, description: 'Dependency vulnerability scanning' },
    container: { icon: Globe, description: 'Container image security' },
    iac: { icon: FileCode, description: 'Infrastructure as Code analysis' },
    secret: { icon: Key, description: 'Secret detection and scanning' },
  };

  const handleScan = async () => {
    if (!repoUrl) {
      setError('Please enter a repository URL');
      return;
    }

    setIsScanning(true);
    setScanProgress(0);
    setScanComplete(false);
    setError(null);

    try {
      const response = await api.createScan({
        repo_url: repoUrl,
        scan_types: scanTypes,
      });

      if (response.error) {
        throw new Error(response.error);
      }

      const newScanId = (response.data as any)?.scan_id;

      const pollInterval = setInterval(async () => {
        if (!newScanId) return;

        const statusResponse = await api.getScanStatus(newScanId);
        
        if (statusResponse.data) {
          const progress = statusResponse.data.progress || 0;
          setScanProgress(progress);

          const phaseIndex = Math.floor((progress / 100) * scanPhases.length);
          if (phaseIndex < scanPhases.length) {
            setCurrentPhase(scanPhases[phaseIndex].name);
          }

          if (statusResponse.data.status === 'completed') {
            clearInterval(pollInterval);
            setIsScanning(false);
            setScanComplete(true);
            
            const findingsResponse = await api.getScanFindings(newScanId);
            setScanResults({
              totalFindings: findingsResponse.data?.total || 0,
              findings: findingsResponse.data?.findings || [],
              scanId: newScanId,
            });
          }
        }
      }, 1000);

    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start scan');
      setIsScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      <Card className="bg-slate-900 border-slate-800">
        <CardHeader>
          <CardTitle className="text-white">Security Scanner</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="repo-url" className="text-slate-300">Repository URL</Label>
            <Input
              id="repo-url"
              placeholder="https://github.com/user/repo"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              className="bg-slate-800 border-slate-700 text-white placeholder:text-slate-500"
              disabled={isScanning}
            />
          </div>

          <div className="space-y-2">
            <Label className="text-slate-300">Scan Types</Label>
            <div className="grid grid-cols-2 gap-2">
              {Object.entries(scanTypeDetails).map(([key, detail]) => {
                const Icon = detail.icon;
                return (
                  <button
                    key={key}
                    onClick={() => {
                      if (scanTypes.includes(key)) {
                        setScanTypes(scanTypes.filter(t => t !== key));
                      } else {
                        setScanTypes([...scanTypes, key]);
                      }
                    }}
                    className={`flex items-center gap-2 p-3 rounded-lg border transition-colors ${
                      scanTypes.includes(key)
                        ? 'bg-blue-600 border-blue-600 text-white'
                        : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700'
                    }`}
                    disabled={isScanning}
                  >
                    <Icon className="h-4 w-4" />
                    <span className="text-sm">{key}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-red-900/50 border border-red-800 text-red-400 text-sm">
              {error}
            </div>
          )}

          <Button
            onClick={handleScan}
            disabled={isScanning || !repoUrl}
            className="w-full bg-blue-600 hover:bg-blue-700 text-white"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                Scanning...
              </>
            ) : (
              'Start Scan'
            )}
          </Button>
        </CardContent>
      </Card>

      {isScanning && (
        <Card className="bg-slate-900 border-slate-800">
          <CardHeader>
            <CardTitle className="text-white">Scan Progress</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="flex items-center justify-between text-sm">
                <span className="text-slate-300">{currentPhase}</span>
                <span className="text-white font-medium">{scanProgress}%</span>
              </div>
              <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                <div 
                  className="h-full bg-blue-600 transition-all duration-300"
                  style={{ width: `${scanProgress}%` }}
                />
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {scanComplete && scanResults && (
        <Card className="bg-slate-900 border-slate-800">
          <CardHeader>
            <CardTitle className="text-white">Scan Results</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="p-4 bg-slate-800 rounded-lg">
                  <div className="text-2xl font-bold text-white">{scanResults.totalFindings}</div>
                  <div className="text-sm text-slate-400">Total Findings</div>
                </div>
                <div className="p-4 bg-slate-800 rounded-lg">
                  <div className="text-2xl font-bold text-green-500">{scanResults.findings.filter((f: any) => f.severity === 'critical').length}</div>
                  <div className="text-sm text-slate-400">Critical</div>
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
