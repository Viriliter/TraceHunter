import { Component, OnInit, OnDestroy, ChangeDetectorRef, NgZone } from '@angular/core';
import { NgClass } from '@angular/common';
import { AlertService } from '../../services/alert.service';
import { MonitoringService } from '../../services/monitoring.service';
import { Alert, SystemStats, MonitorStatus, SystemPerformance } from '../../models/alert.model';

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [NgClass],
  templateUrl: './dashboard.component.html',
  styleUrls: ['./dashboard.component.scss']
})
export class DashboardComponent implements OnInit, OnDestroy {
  stats?: SystemStats;
  monitors: MonitorStatus[] = [];
  recentAlerts: Alert[] = [];
  performance?: SystemPerformance;

  constructor(
    private alertService: AlertService,
    private monitoringService: MonitoringService,
    private cdr: ChangeDetectorRef,
    private ngZone: NgZone
  ) {}

  ngOnInit(): void {
    this.loadSystemStats();
    this.loadMonitors();
    this.subscribeToAlerts();
    this.startPerformanceMonitoring();
  }

  ngOnDestroy(): void {
    // Cleanup handled by Angular automatically
  }

  private loadSystemStats(): void {
    this.monitoringService.getSystemStats().subscribe(stats => {
      this.stats = stats;
    });
  }

  private loadMonitors(): void {
    this.monitoringService.getMonitorStatus().subscribe(monitors => {
      this.monitors = monitors;
    });
  }

  private subscribeToAlerts(): void {
    this.alertService.alerts$.subscribe(alerts => {
      this.recentAlerts = alerts.slice(0, 5);
      if (this.stats) {
        this.stats.total_alerts = alerts.length;
        this.stats.critical_alerts = alerts.filter(a => a.severity === 'critical').length;
      }
    });
  }

  private startPerformanceMonitoring(): void {
    this.monitoringService.loadSystemPerformance();

    this.monitoringService.getSystemPerformance().subscribe(performance => {
      this.ngZone.run(() => {
        this.performance = performance;
        this.cdr.detectChanges();
      });
    });
  }

  getSeverityColor(severity: string): string {
    return this.alertService.getSeverityColor(severity);
  }

  formatTime(timestamp: string | null): string {
    if (!timestamp) {
      return 'Never';
    }

    try {
      const date = new Date(timestamp);
      const now = new Date();
      const diffMs = now.getTime() - date.getTime();
      const diffMins = Math.floor(diffMs / 60000);

      if (diffMins < 1) return 'Just now';
      if (diffMins < 60) return `${diffMins}m ago`;
      const diffHours = Math.floor(diffMins / 60);
      if (diffHours < 24) return `${diffHours}h ago`;
      return date.toLocaleDateString();
    } catch {
      return 'Unknown';
    }
  }

  formatBytes(bytes: number): string {
    if (bytes === 0) return '0 GB';
    return bytes.toFixed(1) + ' GB';
  }

  formatSpeed(speed: number): string {
    if (speed < 1) return (speed * 1024).toFixed(0) + ' KB/s';
    return speed.toFixed(1) + ' MB/s';
  }

  formatBandwidth(bandwidth: number): string {
    return bandwidth.toFixed(1) + ' Mbps';
  }

  getPerformanceColor(percentage: number): string {
    if (percentage >= 80) return '#ef4444';
    if (percentage >= 60) return '#f59e0b';
    return '#10b981';
  }
}
