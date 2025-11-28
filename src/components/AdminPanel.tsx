import { useState } from 'react';
import { Shield, ShieldAlert, Info, CheckCircle2, AlertTriangle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Switch } from '@/components/ui/switch';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';

interface Anomaly {
  id: string;
  timestamp: Date;
  threatType: string;
  details: string;
  sender: string;
}

interface AdminPanelProps {
  safeMode: boolean;
  onSafeModeToggle: () => void;
  anomalies: Anomaly[];
}

export const AdminPanel = ({ safeMode, onSafeModeToggle, anomalies }: AdminPanelProps) => {
  const protectionMeasures = [
    { name: 'Emoji Encryption Detection', active: safeMode, description: 'Detects hidden messages in emoji sequences' },
    { name: 'Zero-Width Unicode Scanner', active: safeMode, description: 'Identifies invisible character encoding' },
    { name: 'Homoglyph Protection', active: safeMode, description: 'Prevents look-alike character attacks' },
    { name: 'Steganography Analysis', active: safeMode, description: 'Scans images for hidden data' },
    { name: 'Base64/Hash Blocker', active: safeMode, description: 'Blocks encoded content transmission' },
    { name: 'PCAP File Filter', active: safeMode, description: 'Prevents network capture file uploads' },
    { name: 'Metadata Sanitizer', active: safeMode, description: 'Strips hidden document metadata' },
    { name: 'White-on-White Detection', active: safeMode, description: 'Reveals hidden text in documents' },
  ];

  return (
    <Card className="h-screen border-r border-border bg-card flex flex-col">
      {/* Header */}
      <div className="p-6 border-b border-border">
        <div className="flex items-center gap-3 mb-4">
          {safeMode ? (
            <Shield className="w-8 h-8 text-cyber-safe" />
          ) : (
            <ShieldAlert className="w-8 h-8 text-cyber-alert" />
          )}
          <div>
            <h2 className="text-xl font-bold text-foreground">Admin Monitor</h2>
            <p className="text-xs text-muted-foreground">Cyphex Security System</p>
          </div>
        </div>

        {/* Safe Mode Toggle */}
        <div className="flex items-center justify-between p-4 bg-secondary rounded-lg">
          <div className="flex items-center gap-2">
            <span className="font-semibold text-foreground">Safe Mode</span>
            <Dialog>
              <DialogTrigger asChild>
                <Button variant="ghost" size="icon" className="h-6 w-6">
                  <Info className="h-4 w-4 text-primary" />
                </Button>
              </DialogTrigger>
              <DialogContent className="bg-card border-border">
                <DialogHeader>
                  <DialogTitle className="text-foreground">Active Protection Measures</DialogTitle>
                  <DialogDescription className="text-muted-foreground">
                    Current security features enabled in Safe Mode
                  </DialogDescription>
                </DialogHeader>
                <ScrollArea className="max-h-96">
                  <div className="space-y-3 mt-4">
                    {protectionMeasures.map((measure, idx) => (
                      <div
                        key={idx}
                        className="flex items-start gap-3 p-3 bg-secondary rounded-md"
                      >
                        {measure.active ? (
                          <CheckCircle2 className="w-5 h-5 text-cyber-safe flex-shrink-0 mt-0.5" />
                        ) : (
                          <AlertTriangle className="w-5 h-5 text-muted-foreground flex-shrink-0 mt-0.5" />
                        )}
                        <div>
                          <p className="font-semibold text-sm text-foreground">{measure.name}</p>
                          <p className="text-xs text-muted-foreground">{measure.description}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </DialogContent>
            </Dialog>
          </div>
          <Switch
            checked={safeMode}
            onCheckedChange={onSafeModeToggle}
            className="data-[state=checked]:bg-cyber-safe"
          />
        </div>

        <div className={`mt-3 text-center text-sm font-bold ${safeMode ? 'text-cyber-safe' : 'text-cyber-alert'}`}>
          {safeMode ? '🔒 PROTECTED' : '⚠️ VULNERABLE'}
        </div>
      </div>

      {/* Anomaly Log */}
      <div className="flex-1 flex flex-col p-6 overflow-hidden">
        <h3 className="text-lg font-bold text-foreground mb-4 flex items-center gap-2">
          <AlertTriangle className="w-5 h-5 text-cyber-alert" />
          Threat Log
        </h3>
        <ScrollArea className="flex-1">
          <div className="space-y-3">
            {anomalies.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                <CheckCircle2 className="w-12 h-12 mx-auto mb-2 text-cyber-safe" />
                <p className="text-sm">No threats detected</p>
                <p className="text-xs">System is secure</p>
              </div>
            ) : (
              anomalies.map((anomaly) => (
                <Card
                  key={anomaly.id}
                  className="p-4 bg-secondary border-l-4 border-l-cyber-alert"
                >
                  <div className="flex items-start justify-between mb-2">
                    <span className="font-bold text-sm text-cyber-alert">{anomaly.threatType}</span>
                    <span className="text-xs text-muted-foreground">
                      {anomaly.timestamp.toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-xs text-foreground mb-1">From: {anomaly.sender}</p>
                  <p className="text-xs text-muted-foreground">{anomaly.details}</p>
                </Card>
              ))
            )}
          </div>
        </ScrollArea>
      </div>
    </Card>
  );
};
