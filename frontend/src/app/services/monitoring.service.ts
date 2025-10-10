import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, of } from 'rxjs';
import { MonitorStatus, SystemStats } from '../models/alert.model';

@Injectable({
  providedIn: 'root'
})
export class MonitoringService {
  private apiUrl = '/api';

  constructor(private http: HttpClient) {}

  getMonitorStatus(): Observable<MonitorStatus[]> {
    // Mock data for now - replace with actual API call when available
    return of([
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
    ]);
  }

  getSystemStats(): Observable<SystemStats> {
    // Mock data - replace with actual API call
    return of({
      totalAlerts: 42,
      criticalAlerts: 3,
      activeMonitors: 3,
      threatsBlocked: 7,
      uptime: '2h 15m'
    });
  }
}

