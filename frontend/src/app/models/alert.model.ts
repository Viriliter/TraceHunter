export interface Alert {
  id: string;
 alert_id?: string;  // New field from backend
  timestamp: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | 'Critical' | 'High' | 'Medium' | 'Low';
  type: string;
  message: string;
  source: string;
  process_name?: string;  // Changed to match backend naming
  processName?: string;   // Keep for backward compatibility
  process_id?: number;    // Changed to match backend naming
  processId?: number;     // Keep for backward compatibility
  filePath?: string;
  details?: AlertDetails;
}

export interface AlertDetails {
  related_events?: any[];
  event_id?: string;
  processName?: string;
  processId?: number;
  filePath?: string;
  [key: string]: any;
}

export interface MonitorStatus {
  name: string;
  status: 'active' | 'inactive' | 'error';
  lastUpdate: string;
  eventsProcessed: number;
}

export interface MonitorEvent {
  provider: string;
  activity: string;
  process_name: string;
  process_id?: number;
  timestamp: string;
  details: any;
}

export interface SystemStats {
  totalAlerts: number;
  criticalAlerts: number;
  activeMonitors: number;
  threatsBlocked: number;
  uptime?: string;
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
    physical_cores?: number;
  };
  memory: {
    used: number;
    total: number;
    percentage: number;
    available?: number;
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
    total_sent_gb?: number;
    total_received_gb?: number;
  };
  system?: {
    uptime_seconds: number;
    uptime_hours: number;
  };
  timestamp: string;
}
