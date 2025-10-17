import { Component, OnInit } from '@angular/core';
import { NgClass } from '@angular/common';
import { AlertService } from '../../services/alert.service';
import { MonitoringService } from '../../services/monitoring.service';
import { Alert, SystemStats, MonitorStatus } from '../../models/alert.model';

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [NgClass],
  templateUrl: './dashboard.component.html',
  styleUrls: ['./dashboard.component.scss']
})
export class DashboardComponent implements OnInit {
  stats?: SystemStats;
  monitors: MonitorStatus[] = [];
  recentAlerts: Alert[] = [];

  constructor(
    private alertService: AlertService,
    private monitoringService: MonitoringService
  ) {}

  ngOnInit(): void {
    this.loadSystemStats();
    this.loadMonitors();
    this.subscribeToAlerts();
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
      // Update stats
      if (this.stats) {
        this.stats.totalAlerts = alerts.length;
        this.stats.criticalAlerts = alerts.filter(a => a.severity === 'critical').length;
      }
    });
  }

  getSeverityColor(severity: string): string {
    return this.alertService.getSeverityColor(severity);
  }

  formatTime(timestamp: string): string {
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
      return timestamp;
    }
  }
}
