import { Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { MonitoringService } from '../../services/monitoring.service';
import { MonitorStatus } from '../../models/alert.model';

@Component({
  selector: 'app-monitoring',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="monitoring-page">
      <div class="page-header">
        <div>
          <h2>System Monitoring</h2>
          <p class="subtitle">Real-time monitor status and performance metrics</p>
        </div>
        <button class="btn btn-primary">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
              d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
          </svg>
          Refresh
        </button>
      </div>

      <!-- Monitor Grid -->
      <div class="monitors-section">
        <h3 class="section-title">Active Monitors</h3>
        <div class="monitors-grid">
          <div class="monitor-card" *ngFor="let monitor of monitors">
            <div class="monitor-header">
              <div class="monitor-icon" [class]="monitor.status">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" 
                    *ngIf="monitor.status === 'active'" />
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M10 14l2-2m0 0l2-2m-2 2l-2-2m2 2l2 2m7-2a9 9 0 11-18 0 9 9 0 0118 0z" 
                    *ngIf="monitor.status === 'error'" />
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M21 12a9 9 0 11-18 0 9 9 0 0118 0z" 
                    *ngIf="monitor.status === 'inactive'" />
                </svg>
              </div>
              <div class="monitor-info">
                <h4 class="monitor-name">{{ monitor.name }}</h4>
                <span class="monitor-status" [class]="monitor.status">
                  {{ monitor.status | titlecase }}
                </span>
              </div>
            </div>

            <div class="monitor-metrics">
              <div class="metric">
                <span class="metric-label">Events Processed</span>
                <span class="metric-value">{{ monitor.eventsProcessed | number }}</span>
              </div>
              <div class="metric">
                <span class="metric-label">Last Update</span>
                <span class="metric-value">{{ formatTime(monitor.lastUpdate) }}</span>
              </div>
            </div>

            <div class="monitor-actions">
              <button class="action-btn" [disabled]="monitor.status === 'active'">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M14.752 11.168l-3.197-2.132A1 1 0 0010 9.87v4.263a1 1 0 001.555.832l3.197-2.132a1 1 0 000-1.664z" />
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                Start
              </button>
              <button class="action-btn" [disabled]="monitor.status !== 'active'">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M9 10a1 1 0 011-1h4a1 1 0 011 1v4a1 1 0 01-1 1h-4a1 1 0 01-1-1v-4z" />
                </svg>
                Stop
              </button>
              <button class="action-btn">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                    d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                </svg>
                Configure
              </button>
            </div>
          </div>
        </div>
      </div>

      <!-- System Performance -->
      <div class="performance-section">
        <h3 class="section-title">System Performance</h3>
        <div class="performance-grid">
          <div class="performance-card">
            <div class="performance-header">
              <span class="performance-title">CPU Usage</span>
              <span class="performance-value">45%</span>
            </div>
            <div class="progress-bar">
              <div class="progress-fill" [style.width.%]="45"></div>
            </div>
          </div>

          <div class="performance-card">
            <div class="performance-header">
              <span class="performance-title">Memory Usage</span>
              <span class="performance-value">2.4 GB / 8 GB</span>
            </div>
            <div class="progress-bar">
              <div class="progress-fill" [style.width.%]="30"></div>
            </div>
          </div>

          <div class="performance-card">
            <div class="performance-header">
              <span class="performance-title">Disk I/O</span>
              <span class="performance-value">125 MB/s</span>
            </div>
            <div class="progress-bar">
              <div class="progress-fill" [style.width.%]="60"></div>
            </div>
          </div>

          <div class="performance-card">
            <div class="performance-header">
              <span class="performance-title">Network</span>
              <span class="performance-value">42 Mbps</span>
            </div>
            <div class="progress-bar">
              <div class="progress-fill" [style.width.%]="25"></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  `,
  styleUrls: ['./monitoring.component.scss']
})
export class MonitoringComponent implements OnInit {
  monitors: MonitorStatus[] = [];

  constructor(private monitoringService: MonitoringService) {}

  ngOnInit(): void {
    this.loadMonitors();
  }

  private loadMonitors(): void {
    this.monitoringService.getMonitorStatus().subscribe(monitors => {
      this.monitors = monitors;
    });
  }

  formatTime(timestamp: string): string {
    try {
      const date = new Date(timestamp);
      const now = new Date();
      const diffMs = now.getTime() - date.getTime();
      const diffSecs = Math.floor(diffMs / 1000);

      if (diffSecs < 60) return `${diffSecs}s ago`;
      const diffMins = Math.floor(diffSecs / 60);
      if (diffMins < 60) return `${diffMins}m ago`;
      const diffHours = Math.floor(diffMins / 60);
      return `${diffHours}h ago`;
    } catch {
      return timestamp;
    }
  }
}

