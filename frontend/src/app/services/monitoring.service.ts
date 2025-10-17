import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, BehaviorSubject, of } from 'rxjs';
import { MonitorStatus, SystemStats } from '../models/alert.model';
import { WebsocketService } from './websocket.service';

@Injectable({
  providedIn: 'root'
})
export class MonitoringService {
  private apiUrl = '/api';
  private monitorsSubject = new BehaviorSubject<MonitorStatus[]>([]);
  public monitors$ = this.monitorsSubject.asObservable();

  private statsSubject = new BehaviorSubject<SystemStats>({
    totalAlerts: 0,
    criticalAlerts: 0,
    activeMonitors: 0,
    threatsBlocked: 0,
    uptime: '0m'
  });
  public stats$ = this.statsSubject.asObservable();

  constructor(
    private http: HttpClient,
    private websocketService: WebsocketService
  ) {
    this.initializeWebSocket();
    this.loadSystemStats();
  }

  private initializeWebSocket(): void {
    // Listen for initial monitors data
    this.websocketService.initialMonitors.subscribe(monitors => {
      console.log('🖥️ Received initial monitors from WebSocket:', monitors);
      this.monitorsSubject.next(monitors);
    });

    // Listen for real-time monitor updates
    this.websocketService.monitorUpdates.subscribe(monitor => {
      console.log('📊 Monitor update received:', monitor);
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
        console.log('⚠️ WebSocket disconnected - using fallback data');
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

  private getMockMonitors(): MonitorStatus[] {
    return [
      {
        name: 'File System Monitor',
        status: 'active',
        lastUpdate: new Date().toISOString(),
        eventsProcessed: 1523
      },
      {
        name: 'I/O Monitor',
        status: 'active',
        lastUpdate: new Date().toISOString(),
        eventsProcessed: 892
      },
      {
        name: 'Entropy Monitor',
        status: 'inactive',
        lastUpdate: new Date().toISOString(),
        eventsProcessed: 0
      },
      {
        name: 'Registry Monitor',
        status: 'inactive',
        lastUpdate: new Date().toISOString(),
        eventsProcessed: 0
      },
      {
        name: 'Process Monitor',
        status: 'active',
        lastUpdate: new Date().toISOString(),
        eventsProcessed: 2341
      }
    ];
  }
}
