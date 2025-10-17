export interface Alert {
  id: string;
  timestamp: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  type: string;
  message: string;
  source: string;
  processName?: string;
  processId?: number;
  filePath?: string;
  details?: any;
}

export interface MonitorStatus {
  name: string;
  status: 'active' | 'inactive' | 'error';
  lastUpdate: string;
  eventsProcessed: number;
}

export interface SystemStats {
  totalAlerts: number;
  criticalAlerts: number;
  activeMonitors: number;
  threatsBlocked: number;
  uptime: string;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  path: string;
  suspiciousScore: number;
  activities: string[];
}

export interface SystemPerformance {
  cpu: {
    usage: number;
    cores: number;
  };
  memory: {
    used: number;
    total: number;
    percentage: number;
  };
  disk: {
    read: number;
    write: number;
    usage: number;
  };
  network: {
    sent: number;
    received: number;
    bandwidth: number;
  };
  timestamp: string;
}
