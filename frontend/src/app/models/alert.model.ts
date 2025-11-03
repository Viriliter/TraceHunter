export interface Alert {
  id: string;
  alert_id?: string;  // New field from backend
  timestamp: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | 'Critical' | 'High' | 'Medium' | 'Low';
  type: string;
  message: string;
  source: string;
  process_name?: string;
  process_id?: number;
  process_path?: string;
  details?: AlertDetails;
}

export interface AlertDetails {
  process_name?: string;
  process_id?: number;
  process_path?: string;
  related_events?: any[];
  [key: string]: any;
}

export interface MonitorStatus {
  name: string;
  status: 'active' | 'inactive' | 'error' | 'stale' | 'enabled' | 'disabled';
  last_update: string | null;
  events_processed: number;
  running?: boolean;
  enabled_in_config?: boolean;
}

export interface MonitorEvent {
  provider: string;
  activity: string;
  process_name: string;
  process_id?: number;
  process_path?: string;
  timestamp: string;
  details: any;
}

export interface SystemStats {
  total_alerts: number;
  critical_alerts: number;
  active_monitors: number;
  threats_blocked: number;
  uptime?: string;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  path: string;
  suspicious_score: number;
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
