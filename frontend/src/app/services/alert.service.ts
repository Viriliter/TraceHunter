import { Injectable } from '@angular/core';
import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Observable, BehaviorSubject } from 'rxjs';
import { Alert } from '../models/alert.model';
import { WebsocketService } from './websocket.service';
import { NotificationService } from './notification.service';

@Injectable({
  providedIn: 'root'
})
export class AlertService {
  private apiUrl = '/api';
  private alertsSubject = new BehaviorSubject<Alert[]>([]);
  public alerts$ = this.alertsSubject.asObservable();
  private alertCounter = 0; // Counter to ensure unique IDs

  constructor(
    private http: HttpClient,
    private websocketService: WebsocketService,
    private notificationService: NotificationService
  ) {
    this.initializeWebSocket();
  }

  private initializeWebSocket(): void {
    // Listen for initial alerts when connection is established
    console.log('Alert service initialized the WebSocket');

    this.websocketService.initialAlerts.subscribe(alerts => {
      console.log('📥 Received initial alerts from WebSocket:', alerts);
      const parsedAlerts = this.parseAlerts(alerts);
      // Sort alerts by timestamp descending (most recent first)
      const sortedAlerts = parsedAlerts.sort((a, b) =>
        new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
      );
      this.alertsSubject.next(sortedAlerts);

      // Add initial alerts to notification service (mark as read, no toast)
      sortedAlerts.forEach(alert => {
        this.notificationService.addNotification(alert, true);
      });
    });

    // Listen for new alerts in real-time
    this.websocketService.newAlerts.subscribe(alert => {
      console.log('🚨 New alert received via WebSocket:', alert);
      const currentAlerts = this.alertsSubject.value;
      const parsedAlert = this.parseAlert(alert);
      // Add new alert at the beginning of the array
      this.alertsSubject.next([parsedAlert, ...currentAlerts]);

      // Add new alert to notification service (unread, will show toast)
      this.notificationService.addNotification(parsedAlert, false);

      // Play sound notification for High and Critical alerts
      if (this.isHighPriorityAlert(parsedAlert)) {
        this.playNotificationSound();
      }
    });
  }

  private isHighPriorityAlert(alert: Alert): boolean {
    const severity = alert.severity.toLowerCase();
    return severity === 'high' || severity === 'critical';
  }

  private playNotificationSound(): void {
    try {
      const audio = new Audio('assets/sounds/notification.mp3');
      audio.volume = 0.5;
      audio.play().catch(err => console.log('Could not play notification sound:', err));
    } catch (err) {
      console.log('Notification sound not available:', err);
    }
  }

  getAlerts(): Observable<Alert[]> {
    return this.alerts$;
  }

  private parseAlerts(rawAlerts: any[]): Alert[] {
    return rawAlerts.map(alert => this.parseAlert(alert));
  }

  private parseAlert(alert: any): Alert {
    // If already parsed object from WebSocket
    console.log("Parsing alert:", alert);
    if (alert.id && alert.severity && alert.message) {
      return {
        id: alert.id,
        timestamp: alert.timestamp || new Date().toISOString(),
        severity: alert.severity.toLowerCase(),
        type: alert.type || this.inferAlertType(alert.message),
        message: alert.message,
        source: alert.source || 'System',
        process_name: alert.process_name,
        process_id: alert.process_id,
        process_path: alert.process_path,
        details: alert.details || this.parseDetails(alert.message)
      };
    }

    // Parse string format from old backend
    const alertStr = typeof alert === 'string' ? alert : JSON.stringify(alert);
    const match = alertStr.match(/\[(\w+)\]\s*\[([^\]]+)\]\s*\[([^\]]+)\]\s*(.+)/);

    if (match) {
      const [, severity, timestamp, source, message] = match;
      return {
        id: this.generateUniqueId(),
        timestamp: timestamp,
        severity: severity.toLowerCase() as any,
        type: this.inferAlertType(message),
        message: message,
        source: source,
        details: this.parseDetails(message)
      };
    }

    // Fallback format
    return {
      id: this.generateUniqueId(),
      timestamp: new Date().toISOString(),
      severity: 'info',
      type: 'Unknown',
      message: alertStr,
      source: 'System'
    };
  }

  private generateUniqueId(): string {
    // Combine timestamp, counter, and random number for guaranteed uniqueness
    this.alertCounter++;
    return `alert-${Date.now()}-${this.alertCounter}-${Math.floor(Math.random() * 10000)}`;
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
    if (pidMatch) details.process_id = parseInt(pidMatch[1]);

    const processMatch = message.match(/process[:\s]+([^\s,]+)/i);
    if (processMatch) details.process_name = processMatch[1];

    // Extract file paths
    const pathMatch = message.match(/(?:path|file)[:\s]+([^\s,]+)/i);
    if (pathMatch) details.file_path = pathMatch[1];

    return details;
  }

  getSeverityColor(severity: string): string {
    const colors: any = {
      critical: '#ef4444',
      high: '#f59e0b',
      medium: '#3b82f6',
      low: '#10b981',
      info: '#6b7280'
    };
    return colors[severity] || colors.info;
  }

  clearAlerts(): void {
    console.log('🗑️ Clearing all alerts');
    this.alertsSubject.next([]);
  }

  // Dismiss an alert on the backend so future events from same pid or path are ignored
  dismissAlert(pid?: number, path?: string): Observable<any> {
    const body: any = {};
    if (pid !== undefined && pid !== null) body.pid = pid;
    if (path) body.path = path;
    const headers = new HttpHeaders({
      'X-Requested-With': 'XMLHttpRequest',
      'Content-Type': 'application/json'
    });
    return this.http.post(`${this.apiUrl}/alerts/dismiss`, body, { headers });
  }

  // Quarantine a process by pid and/or path
  quarantineProcess(pid?: number, path?: string, process_name?: string, reason?: string): Observable<any> {
    const body: any = {};
    if (pid !== undefined && pid !== null) body.pid = pid;
    if (path) body.path = path;
    if (process_name) body.process_name = process_name;
    if (reason) body.reason = reason;
    const headers = new HttpHeaders({
      'X-Requested-With': 'XMLHttpRequest',
      'Content-Type': 'application/json'
    });
    return this.http.post(`${this.apiUrl}/alerts/quarantine`, body, { headers });
  }
}
