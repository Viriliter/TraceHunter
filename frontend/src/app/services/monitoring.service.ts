import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, BehaviorSubject, ReplaySubject } from 'rxjs';
import { MonitorStatus, SystemStats, SystemPerformance } from '../models/alert.model';
import { WebsocketService } from './websocket.service';

@Injectable({
  providedIn: 'root'
})
export class MonitoringService {
  private apiUrl = '/api';
  private monitorsSubject = new BehaviorSubject<MonitorStatus[]>([]);
  public monitors$ = this.monitorsSubject.asObservable();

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
    private websocketService: WebsocketService
  ) {
    this.initializeWebSocket();
    this.loadSystemStats();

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
    // Listen for initial monitors data
    this.websocketService.initialMonitors.subscribe(monitors => {
      this.monitorsSubject.next(monitors);
    });

    // Listen for real-time monitor updates
    this.websocketService.monitorUpdates.subscribe(monitor => {
      const currentMonitors = this.monitorsSubject.value;
      const index = currentMonitors.findIndex(m => m.name === monitor.name);

      if (index !== -1) {
        // Update existing monitor
        currentMonitors[index] = monitor;
        this.monitorsSubject.next([...currentMonitors]);
      } else {
        // Add new monitor
        this.monitorsSubject.next([...currentMonitors, monitor]);
      }
    });

    // Load fallback data if WebSocket is not connected
    this.websocketService.connectionStatus.subscribe(connected => {
      if (!connected) {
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
    this.http.get<SystemPerformance>(`${this.apiUrl}/performance`).subscribe(
      performance => {
        this.performanceSubject.next(performance);
      },
      error => {
        console.error('Error loading system performance:', error);
        // Don't generate mock data here, let WebSocket handle it
      }
    );
  }

  private getMockMonitors(): MonitorStatus[] {
    return [
      {
        name: 'File System Monitor',
        status: 'active',
        last_update: new Date().toISOString(),
        events_processed: 0
      },
      {
        name: 'I/O Monitor',
        status: 'active',
        last_update: new Date().toISOString(),
        events_processed: 0
      },
      {
        name: 'Entropy Monitor',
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
        status: 'active',
        last_update: new Date().toISOString(),
        events_processed: 0
      }
    ];
  }
}
