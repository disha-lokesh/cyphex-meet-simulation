import { useState } from 'react';
import { AdminPanel } from '@/components/AdminPanel';
import { MeetingInterface } from '@/components/MeetingInterface';

interface Anomaly {
  id: string;
  timestamp: Date;
  threatType: string;
  details: string;
  sender: string;
}

const Index = () => {
  const [safeMode, setSafeMode] = useState(true);
  const [anomalies, setAnomalies] = useState<Anomaly[]>([]);

  const handleAnomaly = (anomaly: Anomaly) => {
    setAnomalies((prev) => [anomaly, ...prev]);
  };

  return (
    <div className="flex h-screen overflow-hidden bg-background">
      <div className="w-1/4 min-w-[300px]">
        <AdminPanel
          safeMode={safeMode}
          onSafeModeToggle={() => setSafeMode(!safeMode)}
          anomalies={anomalies}
        />
      </div>
      <div className="flex-1">
        <MeetingInterface safeMode={safeMode} onAnomaly={handleAnomaly} />
      </div>
    </div>
  );
};

export default Index;
