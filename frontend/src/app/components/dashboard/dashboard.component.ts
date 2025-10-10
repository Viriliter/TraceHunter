import { Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { AlertService } from '../../services/alert.service';
import { MonitoringService } from '../../services/monitoring.service';
import { Alert, SystemStats, MonitorStatus } from '../../models/alert.model';

@Component({
  selector: 'app-dashboard',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="dashboard">
      <div class="dashboard-header">
        <h2>Dashboard Overview</h2>
        <p class="subtitle">Real-time ransomware detection and monitoring</p>
      </div>

      <!-- Stats Grid -->
      <div class="stats-grid">
        <div class="stat-card">
          <div class="stat-icon danger">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
            </svg>
          </div>
          <div class="stat-content">
            <div class="stat-value">{{ stats?.totalAlerts || 0 }}</div>
            <div class="stat-label">Total Alerts</div>
          </div>
        </div>

        <div class="stat-card">
          <div class="stat-icon critical">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
          </div>
          <div class="stat-content">
            <div class="stat-value">{{ stats?.criticalAlerts || 0 }}</div>
            <div class="stat-label">Critical Alerts</div>
          </div>
        </div>

        <div class="stat-card">
          <div class="stat-icon success">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
          </div>
          <div class="stat-content">
            <div class="stat-value">{{ stats?.activeMonitors || 0 }}</div>
            <div class="stat-label">Active Monitors</div>
          </div>
        </div>

        <div class="stat-card">
          <div class="stat-icon primary">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
            </svg>
          </div>
          <div class="stat-content">
            <div class="stat-value">{{ stats?.threatsBlocked || 0 }}</div>
            <div class="stat-label">Threats Blocked</div>
          </div>
        </div>
      </div>

      <!-- Monitor Status -->
      <div class="section">
        <h3 class="section-title">Monitor Status</h3>
        <div class="monitors-grid">
          <div class="monitor-card" *ngFor="let monitor of monitors">
            <div class="monitor-header">
              <span class="monitor-name">{{ monitor.name }}</span>
              <span class="monitor-status" [class]="monitor.status">
                {{ monitor.status }}
              </span>
            </div>
            <div class="monitor-stats">
              <div class="monitor-stat">
                <span class="stat-label">Events</span>
                <span class="stat-value">{{ monitor.eventsProcessed }}</span>
              </div>
              <div class="monitor-stat">
                <span class="stat-label">Last Update</span>
                <span class="stat-value">{{ formatTime(monitor.lastUpdate) }}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Recent Alerts -->
      <div class="section">
        <h3 class="section-title">Recent Alerts</h3>
        <div class="alerts-list">
          <div class="alert-item" *ngFor="let alert of recentAlerts">
            <div class="alert-indicator" [style.background]="getSeverityColor(alert.severity)"></div>
            <div class="alert-content">
              <div class="alert-header">
                <span class="badge" [ngClass]="'badge-' + alert.severity">{{ alert.severity }}</span>
                <span class="alert-type">{{ alert.type }}</span>
                <span class="alert-time">{{ formatTime(alert.timestamp) }}</span>
              </div>
              <div class="alert-message">{{ alert.message }}</div>
              <div class="alert-source">Source: {{ alert.source }}</div>
            </div>
          </div>
          
          <div class="no-alerts" *ngIf="recentAlerts.length === 0">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
            <p>No alerts detected</p>
          </div>
        </div>
      </div>
    </div>
  `,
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

