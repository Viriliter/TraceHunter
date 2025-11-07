import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, BehaviorSubject, ReplaySubject } from 'rxjs';
import { MonitorStatus, SystemStats, SystemPerformance } from '../models/alert.model';
import { WebsocketService } from './websocket.service';
import { NotificationService } from './notification.service';
import { Alert } from '../models/alert.model';

@Injectable({
  providedIn: 'root'
})
export class MonitoringService {
  private apiUrl = '/api';
  private monitorsSubject = new BehaviorSubject<MonitorStatus[]>([]);
  public monitors$ = this.monitorsSubject.asObservable();

  // Keep track of previous monitor states to detect changes
  private previousMonitorStates = new Map<string, string>();

  private statsSubject = new BehaviorSubject<SystemStats>({
    total_alerts: 0,
    critical_alerts: 0,
    active_monitors: 0,
    threats_blocked: 0,
    uptime: '0m'
  });
  public stats$ = this.statsSubject.asObservable();

  // Use ReplaySubject to automatically replay last value to new subscribers
  private performanceSubject = new ReplaySubject<SystemPerformance>(1);
  public performance$ = this.performanceSubject.asObservable();

  constructor(
    private http: HttpClient,
    private websocketService: WebsocketService,
    private notificationService: NotificationService
  ) {
    this.initializeWebSocket();
    this.loadSystemStats();

    // Load all monitors on service initialization (including page refresh)
    this.loadAllMonitors();

    // Subscribe to WebSocket performance updates
    this.websocketService.performanceUpdates.subscribe({
      next: (performance) => {
        this.performanceSubject.next(performance);
      },
      error: (error) => {
        console.error('Performance subscription error:', error);
      }
    });
  }

  private initializeWebSocket(): void {
    // Listen for initial monitors data from WebSocket
    // Only use this if we don't already have monitors loaded
    this.websocketService.initialMonitors.subscribe(monitors => {
      const currentMonitors = this.monitorsSubject.value;

      // Only update if we don't have any monitors yet or if the new data is better
      // This prevents WebSocket from clearing monitors that were loaded via HTTP
      if (currentMonitors.length === 0 && monitors.length > 0) {
        console.log('Setting initial monitors from WebSocket:', monitors.length);
        this.monitorsSubject.next(monitors);
      } else if (currentMonitors.length > 0) {
        console.log('Skipping WebSocket initial monitors - already have', currentMonitors.length, 'monitors loaded');
      }
    });

    // Listen for real-time monitor updates
    this.websocketService.monitorUpdates.subscribe(monitor => {
      const currentMonitors = this.monitorsSubject.value;
      const index = currentMonitors.findIndex(m => m.name === monitor.name);

      // Ensure last_update is set to current time if not provided
      if (!monitor.last_update) {
        monitor.last_update = new Date().toISOString();
      }

      if (index !== -1) {
        // Update existing monitor, merging with current data
        currentMonitors[index] = {
          ...currentMonitors[index],
          ...monitor,
          last_update: monitor.last_update || new Date().toISOString()
        };
        this.monitorsSubject.next([...currentMonitors]);
      } else {
        // Add new monitor
        this.monitorsSubject.next([...currentMonitors, monitor]);
      }

      // Track monitor state changes for notifications
      this.trackMonitorStateChanges(monitor);
    });

    // Load fallback data if WebSocket is not connected
    this.websocketService.connectionStatus.subscribe(connected => {
      if (!connected) {
        this.loadAllMonitors();
      }
    });
  }

  /**
   * Load all monitors (active and inactive) from the backend API.
   * This is called on page load/refresh to get the complete list of monitors.
   */
  loadAllMonitors(): void {
    this.http.get<{ monitors: MonitorStatus[], total: number, active: number, enabled: number, timestamp: string }>(
      `${this.apiUrl}/monitors/all`
    ).subscribe({
      next: (response) => {
        console.log('Loaded all monitors:', response);
        this.monitorsSubject.next(response.monitors);
      },
      error: (error) => {
        console.error('Error loading all monitors:', error);
        // Fallback to old endpoint if the new one fails
        this.loadMonitorsViaHttp();
      }
    });
  }

  private loadMonitorsViaHttp(): void {
    this.http.get<MonitorStatus[]>(`${this.apiUrl}/monitors`).subscribe(
      monitors => {
        this.monitorsSubject.next(monitors);
      },
      error => {
        console.error('Error loading monitors via HTTP:', error);
        // Use mock data as last resort
        this.monitorsSubject.next(this.getMockMonitors());
      }
    );
  }

  private loadSystemStats(): void {
    this.http.get<SystemStats>(`${this.apiUrl}/stats`).subscribe(
      stats => {
        this.statsSubject.next(stats);
      },
      error => {
        console.error('Error loading system stats:', error);
      }
    );
  }

  getMonitorStatus(): Observable<MonitorStatus[]> {
    return this.monitors$;
  }

  getSystemStats(): Observable<SystemStats> {
    return this.stats$;
  }

  getSystemPerformance(): Observable<SystemPerformance> {
    return this.performance$;
  }

  loadSystemPerformance(): void {
    this.http.get<SystemPerformance>(`${this.apiUrl}/performance`).subscribe({
      next: (performance) => {
        this.performanceSubject.next(performance);
      },
      error: (error) => {
        console.error('Error loading performance data:', error);
      }
    });
  }

  startMonitor(monitorName: string): Observable<any> {
    return this.http.post(`${this.apiUrl}/monitors/${monitorName}/start`, {});
  }

  stopMonitor(monitorName: string): Observable<any> {
    return this.http.post(`${this.apiUrl}/monitors/${monitorName}/stop`, {});
  }

  getTopActiveProcesses(): Observable<any> {
    return this.http.get(`${this.apiUrl}/monitors/process/top-active`);
  }

  private getMockMonitors(): MonitorStatus[] {
    return [
      {
        name: 'File System Monitor',
        status: 'inactive',
        last_update: new Date().toISOString(),
        events_processed: 0
      },
      {
        name: 'I/O Monitor',
        status: 'inactive',
        last_update: new Date().toISOString(),
        events_processed: 0
      },
      {
        name: 'Registry Monitor',
        status: 'inactive',
        last_update: new Date().toISOString(),
        events_processed: 0
      },
      {
        name: 'Process Monitor',
        status: 'inactive',
        last_update: new Date().toISOString(),
        events_processed: 0
      }
    ];
  }

  private trackMonitorStateChanges(monitor: MonitorStatus): void {
    const previousState = this.previousMonitorStates.get(monitor.name);
    const currentState = monitor.status;

    // Only notify if state actually changed and we have a previous state
    if (previousState && previousState !== currentState) {
      // State has changed, create appropriate notification
      const severity = this.getMonitorStatusSeverity(currentState);
      const message = this.getMonitorStatusMessage(monitor.name, currentState, previousState);

      const alert: Alert = {
        id: `monitor-${monitor.name}-${Date.now()}`,
        timestamp: new Date().toISOString(),
        severity: severity,
        type: 'Monitor Status',
        message: message,
        source: 'MonitoringService',
        details: {
          monitor_name: monitor.name,
          previous_status: previousState,
          current_status: currentState,
          events_processed: monitor.events_processed
        }
      };

      this.notificationService.addNotification(alert, false);
      console.log(`📊 Monitor status change notification: ${monitor.name} ${previousState} -> ${currentState}`);
    }

    // Update the tracked state
    this.previousMonitorStates.set(monitor.name, currentState);
  }

  private getMonitorStatusSeverity(status: string): 'critical' | 'high' | 'medium' | 'low' | 'info' {
    switch (status) {
      case 'error':
        return 'high';
      case 'inactive':
      case 'disabled':
        return 'medium';
      case 'stale':
        return 'low';
      case 'active':
      case 'enabled':
        return 'info';
      default:
        return 'info';
    }
  }

  private getMonitorStatusMessage(name: string, currentStatus: string, previousStatus: string): string {
    if (currentStatus === 'error') {
      return `⚠️ ${name} encountered an error`;
    } else if (currentStatus === 'inactive' || currentStatus === 'disabled') {
      return `🔴 ${name} has stopped`;
    } else if (currentStatus === 'active' && previousStatus !== 'active') {
      return `✅ ${name} is now active`;
    } else if (currentStatus === 'stale') {
      return `⏰ ${name} appears to be stale`;
    }
    return `${name} status changed from ${previousStatus} to ${currentStatus}`;
  }
}
