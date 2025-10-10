import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, Subject, interval } from 'rxjs';
import { map, switchMap, startWith } from 'rxjs/operators';
import { Alert } from '../models/alert.model';

@Injectable({
  providedIn: 'root'
})
export class AlertService {
  private apiUrl = '/api';
  private alertsSubject = new Subject<Alert[]>();
  public alerts$ = this.alertsSubject.asObservable();

  constructor(private http: HttpClient) {
    this.startPolling();
  }

  private startPolling(): void {
    // Poll every 2 seconds
    interval(2000)
      .pipe(
        startWith(0),
        switchMap(() => this.getAlerts())
      )
      .subscribe(alerts => {
        this.alertsSubject.next(alerts);
      });
  }

  getAlerts(): Observable<Alert[]> {
    return this.http.get<string[]>(`${this.apiUrl}/alerts`).pipe(
      map(rawAlerts => this.parseAlerts(rawAlerts))
    );
  }

  private parseAlerts(rawAlerts: string[]): Alert[] {
    return rawAlerts.map((alertStr, index) => {
      try {
        // Parse alert string format from backend
        const match = alertStr.match(/\[(\w+)\]\s*\[([^\]]+)\]\s*\[([^\]]+)\]\s*(.+)/);
        if (match) {
          const [, severity, timestamp, source, message] = match;
          return {
            id: `alert-${Date.now()}-${index}`,
            timestamp: timestamp,
            severity: severity.toLowerCase() as any,
            type: this.inferAlertType(message),
            message: message,
            source: source,
            details: this.parseDetails(message)
          };
        }
      } catch (e) {
        console.error('Error parsing alert:', e);
      }

      // Fallback format
      return {
        id: `alert-${Date.now()}-${index}`,
        timestamp: new Date().toISOString(),
        severity: 'info',
        type: 'Unknown',
        message: alertStr,
        source: 'System'
      };
    });
  }

  private inferAlertType(message: string): string {
    if (message.includes('file') || message.includes('File')) return 'File Activity';
    if (message.includes('process') || message.includes('Process')) return 'Process Activity';
    if (message.includes('registry') || message.includes('Registry')) return 'Registry Activity';
    if (message.includes('entropy')) return 'Entropy Analysis';
    if (message.includes('ransomware')) return 'Ransomware Detection';
    return 'System Event';
  }

  private parseDetails(message: string): any {
    const details: any = {};

    // Extract process info
    const pidMatch = message.match(/PID[:\s]+(\d+)/i);
    if (pidMatch) details.processId = parseInt(pidMatch[1]);

    const processMatch = message.match(/process[:\s]+([^\s,]+)/i);
    if (processMatch) details.processName = processMatch[1];

    // Extract file paths
    const pathMatch = message.match(/(?:path|file)[:\s]+([^\s,]+)/i);
    if (pathMatch) details.filePath = pathMatch[1];

    return details;
  }

  getSeverityColor(severity: string): string {
    const colors: any = {
      critical: '#ef4444',
      high: '#f59e0b',
      medium: '#3b82f6',
      low: '#10b981',
      info: '#94a3b8'
    };
    return colors[severity] || colors.info;
  }
}

