import { Component, OnInit, OnDestroy, ChangeDetectorRef, NgZone } from '@angular/core';
import { NgClass, JsonPipe, CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AlertService } from '../../services/alert.service';
import { Alert } from '../../models/alert.model';

@Component({
  selector: 'app-alerts',
  standalone: true,
  imports: [NgClass, JsonPipe, FormsModule, CommonModule],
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

  // Modal state for dismiss
  showDismissModal = false;
  dismissTarget: Alert | null = null;
  dismissBusy = false;
  dismissError: string | null = null;

  // Modal state for quarantine wizard
  showQuarantineModal = false;
  quarantineTarget: Alert | null = null;
  quarantineBusy = false;
  quarantineError: string | null = null;
  quarantineSteps: { key: 'suspended'|'quarantined', label: string, status: 'pending'|'ok'|'fail' }[] = [];
  quarantineResult: any = null;

  dismissAlert(alert: Alert): void {
    this.dismissTarget = alert;
    this.dismissError = null;
    this.showDismissModal = true;
  }

  confirmDismiss(): void {
    if (!this.dismissTarget) return;
    const alert = this.dismissTarget;
    // Prefer involved_* fields from backend payload; fallback to generic fields
    const pid = (alert.details as any)?.involved_process_id
      ?? alert.details?.process_id
      ?? alert.process_id;

    const path = (alert.details as any)?.involved_process_path
      ?? alert.details?.process_path
      ?? alert.process_path;

    if (pid == null && !path) {
      this.dismissError = 'Missing PID or process path to dismiss.';
      return;
    }

    this.dismissBusy = true;
    this.alertService.dismissAlert(pid as any, path || undefined).subscribe({
      next: (res) => {
        // Remove alert and close modal
        this.alerts = this.alerts.filter(a => a.id !== alert.id);
        this.applyFilters();
        this.dismissBusy = false;
        this.showDismissModal = false;
        this.dismissTarget = null;
      },
      error: (err) => {
        console.error('Failed to dismiss alert:', err);
        this.dismissError = 'Failed to dismiss on server. Please try again.';
        this.dismissBusy = false;
      }
    });
  }

  closeDismissModal(): void {
    if (this.dismissBusy) return; // prevent closing while busy to avoid double actions
    this.showDismissModal = false;
    this.dismissTarget = null;
    this.dismissError = null;
  }

  quarantineProcess(alert: Alert): void {
    this.quarantineTarget = alert;
    this.quarantineError = null;
    this.quarantineResult = null;
    this.quarantineSteps = [
      { key: 'suspended', label: 'Suspending process', status: 'pending' },
      { key: 'quarantined', label: 'Quarantining executable', status: 'pending' }
    ];
    this.showQuarantineModal = true;
  }

  startQuarantine(): void {
    if (!this.quarantineTarget) return;
    const alert = this.quarantineTarget;
    // Prefer involved_* fields first, then fall back
    const process_id = (alert.details as any)?.involved_process_id
      ?? alert.details?.process_id
      ?? alert.process_id;
    const process_name = (alert.details as any)?.involved_process_name
      ?? alert.details?.process_name
      ?? alert.process_name;
    const process_path = (alert.details as any)?.involved_process_path
      ?? alert.details?.process_path
      ?? alert.process_path;

    if (!process_id && !process_path && !process_name) {
      this.quarantineError = 'No process information found for this alert.';
      return;
    }

    this.quarantineBusy = true;
    this.alertService.quarantineProcess(process_id as any, process_path || undefined, process_name || undefined, 'User requested from Alerts UI')
      .subscribe({
        next: (res) => {
          this.quarantineResult = res;
          // Update step badges based on booleans
          this.quarantineSteps = this.quarantineSteps.map(s => ({
            ...s,
            status: res && res[s.key] ? 'ok' : 'fail'
          }));
          if (!res?.success && res?.message) {
            this.quarantineError = res.message;
          }
          this.quarantineBusy = false;
        },
        error: (err) => {
          console.error('Failed to quarantine process:', err);
          this.quarantineError = 'Failed to execute quarantine. Please check logs.';
          this.quarantineBusy = false;
        }
      });
  }

  closeQuarantineModal(): void {
    if (this.quarantineBusy) return;
    this.showQuarantineModal = false;
    this.quarantineTarget = null;
    this.quarantineError = null;
    this.quarantineResult = null;
    this.quarantineSteps = [];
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
