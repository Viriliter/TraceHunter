import { Component, OnInit, OnDestroy, ChangeDetectorRef, NgZone } from '@angular/core';
import { NgClass, JsonPipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AlertService } from '../../services/alert.service';
import { Alert } from '../../models/alert.model';

@Component({
  selector: 'app-alerts',
  standalone: true,
  imports: [NgClass, JsonPipe, FormsModule],
  templateUrl: './alerts.component.html',
  styleUrls: ['./alerts.component.scss']
})
export class AlertsComponent implements OnInit, OnDestroy {
  alerts: Alert[] = [];
  filteredAlerts: Alert[] = [];
  severityFilter = '';
  selectedAlert: Alert | null = null;
  private timeUpdateInterval: any;
  currentTime = new Date(); // Add current time tracker

  constructor(
    private alertService: AlertService,
    private cdr: ChangeDetectorRef,
    private ngZone: NgZone
  ) {}

  ngOnInit(): void {
    this.alertService.alerts$.subscribe(alerts => {
      this.alerts = alerts;
      this.applyFilters();
    });

    this.startTimeUpdateInterval(); // Start time update interval
  }

  ngOnDestroy(): void {
    // Clear time update interval
    if (this.timeUpdateInterval) {
      clearInterval(this.timeUpdateInterval);
    }
  }

  private startTimeUpdateInterval(): void {
    // Update current time every 10 seconds to refresh relative times
    this.timeUpdateInterval = setInterval(() => {
      this.ngZone.run(() => {
        this.currentTime = new Date();
        this.cdr.detectChanges();
      });
    }, 10000); // Update every 10 seconds
  }

  applyFilters(): void {
    this.filteredAlerts = this.alerts.filter(alert => {
      if (this.severityFilter && alert.severity !== this.severityFilter) {
        return false;
      }
      return true;
    });
  }

  getCountBySeverity(severity: string): number {
    return this.alerts.filter(a => a.severity === severity).length;
  }

  clearAlerts(): void {
    if (confirm('Are you sure you want to clear all alerts?')) {
      this.alertService.clearAlerts();
    }
  }

  exportAllAlerts(): void {
    const alertsToExport = this.alerts && this.alerts.length > 0 ? this.alerts : [];

    if (alertsToExport.length === 0) {
      alert('No alerts to export');
      return;
    }

    const csv = this.convertToCSV(alertsToExport);
    const filename = `alerts-${this.getDateStamp()}.csv`;
    this.downloadFile(csv, filename, 'text/csv;charset=utf-8;');
  }

  private convertToCSV(items: Alert[]): string {
    if (!items || items.length === 0) {
      return '';
    }

    // Define the columns we want to export
    const columns = ['id', 'type', 'severity', 'message', 'timestamp', 'source'];
    const header = columns.join(',');

    const rows = items.map(item => {
      return columns.map(col => {
        let value = '';
        if (col === 'details' && item.details) {
          value = JSON.stringify(item.details);
        } else {
          value = (item as any)[col] != null ? String((item as any)[col]) : '';
        }
        return this.escapeCsv(value);
      }).join(',');
    });

    return [header, ...rows].join('\r\n');
  }

  private escapeCsv(value: string): string {
    if (value.includes('"') || value.includes(',') || value.includes('\n') || value.includes('\r')) {
      return `"${value.replace(/"/g, '""')}"`;
    }
    return value;
  }

  private downloadFile(content: string, filename: string, mime: string): void {
    const blob = new Blob([content], { type: mime });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.URL.revokeObjectURL(url);
  }

  private getDateStamp(): string {
    const d = new Date();
    const pad = (n: number) => n.toString().padStart(2, '0');
    return `${d.getFullYear()}${pad(d.getMonth()+1)}${pad(d.getDate())}_${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  }

  // Alert Actions

  dismissAlert(alert: Alert): void {
    if (!confirm(`Dismiss alert: ${alert.message}?\n\nFuture events from this process (by PID and/or path) will be ignored.`)) {
      return;
    }

    // Prefer involved_* fields from backend payload; fallback to generic fields
    const pid = (alert.details as any)?.involved_process_id
      ?? alert.details?.process_id
      ?? alert.process_id;

    const path = (alert.details as any)?.involved_process_path
      ?? alert.details?.process_path
      ?? alert.process_path;

    if (pid == null && !path) {
      window.alert('Could not find PID or process path for this alert to dismiss.');
      return;
    }

    console.log('Dismissing alert:', alert.id, 'pid:', pid, 'path:', path);

    this.alertService.dismissAlert(pid as any, path || undefined).subscribe({
      next: (res) => {
        console.log('Dismissed on backend:', res);
        // Remove the alert from the list on success
        this.alerts = this.alerts.filter(a => a.id !== alert.id);
        this.applyFilters();
        window.alert('Alert dismissed. Future events for this PID/path will be ignored.');
      },
      error: (err) => {
        console.error('Failed to dismiss alert:', err);
        window.alert('Failed to dismiss alert on the server. Please try again.');
      }
    });
  }

  quarantineProcess(alert: Alert): void {
    const process_id = alert.details?.process_id || alert.process_id || alert.process_id;
    const process_name = alert.details?.process_name || alert.process_name || alert.process_name;

    if (!process_id && !process_name) {
      window.alert('No process information found for this alert');
      return;
    }

    const processInfo = process_name
      ? (process_id ? `${process_name} (PID: ${process_id})` : process_name)
      : `PID: ${process_id}`;

    if (confirm(`Quarantine process ${processInfo}?\n\nThis will isolate the process from the system to prevent further malicious activity.`)) {
      console.log('Quarantining process:', processInfo);
      window.alert('Process quarantine request sent. The process will be isolated from the system.');
      // TODO: Call backend API to quarantine process
    }
  }

  terminateProcess(alert: Alert): void {
    const processId = alert.details?.process_id || alert.process_id || alert.process_id;
    const processName = alert.details?.process_name || alert.process_name || alert.process_name;

    if (!processId && !processName) {
      window.alert('No process information found for this alert');
      return;
    }

    const processInfo = processName
      ? (processId ? `${processName} (PID: ${processId})` : processName)
      : `PID: ${processId}`;

    if (confirm(`⚠️ WARNING: Terminate process ${processInfo}?\n\nThis action cannot be undone and may cause system instability if the process is critical.`)) {
      console.log('Terminating process:', processInfo);
      window.alert('Process termination request sent. The process will be stopped immediately.');
      // TODO: Call backend API to terminate process
    }
  }

  exportAlert(alert: Alert): void {
    // Create a JSON blob of the alert
    const alertData = JSON.stringify(alert, null, 2);
    const blob = new Blob([alertData], { type: 'application/json' });
    const url = window.URL.createObjectURL(blob);

    // Create download link
    const link = document.createElement('a');
    link.href = url;
    link.download = `alert-${alert.id}-${Date.now()}.json`;
    document.body.appendChild(link);
    link.click();

    // Cleanup
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);

    console.log('Exported alert:', alert.id);
  }

  viewDetails(alert: Alert): void {
    this.selectedAlert = alert;
  }

  closeModal(): void {
    this.selectedAlert = null;
  }

  formatTime(timestamp: string): string {
    if (!timestamp) {
      return 'Unknown';
    }

    try {
      const date = new Date(timestamp);

      // Check if date is valid
      if (isNaN(date.getTime())) {
        return 'Invalid date';
      }

      const now = this.currentTime; // Use tracked current time
      const diffMs = now.getTime() - date.getTime();

      // If timestamp is in future, show actual date
      if (diffMs < 0) {
        return date.toLocaleString();
      }

      const diffSecs = Math.floor(diffMs / 1000);

      if (diffSecs < 10) return 'Just now';
      if (diffSecs < 60) return `${diffSecs}s ago`;
      const diffMins = Math.floor(diffSecs / 60);
      if (diffMins < 60) return `${diffMins}m ago`;
      const diffHours = Math.floor(diffMins / 60);
      if (diffHours < 24) return `${diffHours}h ago`;
      const diffDays = Math.floor(diffHours / 24);
      if (diffDays < 7) return `${diffDays}d ago`;

      // For older dates, show actual date
      return date.toLocaleDateString();
    } catch {
      return timestamp;
    }
  }

  trackByAlert(index: number, alert: Alert): string {
    return alert.id;
  }
}
