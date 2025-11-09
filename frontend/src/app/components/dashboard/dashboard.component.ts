import { Component, OnInit, OnDestroy, ChangeDetectorRef, NgZone } from '@angular/core';
import { NgClass } from '@angular/common';
import { AlertService } from '../../services/alert.service';
import { MonitoringService } from '../../services/monitoring.service';
import { WebsocketService } from '../../services/websocket.service';
import { Alert, SystemStats, MonitorStatus, SystemPerformance } from '../../models/alert.model';
import { Subscription } from 'rxjs';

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
  isSystemActive = false;
  isReconnecting = false;
  reconnectionStatus = { attempts: 0, maxAttempts: 20, canRetry: true };
  private subscriptions: Subscription[] = [];
  private timeUpdateInterval: any;
  currentTime = new Date(); // Add current time tracker

  constructor(
    private alertService: AlertService,
    private monitoringService: MonitoringService,
    private websocketService: WebsocketService,
    private cdr: ChangeDetectorRef,
    private ngZone: NgZone
  ) {}

  ngOnInit(): void {
    // Subscribe to connection status FIRST to get initial state
    this.subscribeToConnectionStatus();

    this.loadSystemStats();
    this.loadMonitors();
    this.subscribeToAlerts();
    this.startPerformanceMonitoring();
    this.startTimeUpdateInterval(); // Start time update interval

    // Check reconnection status periodically
    this.checkReconnectionStatus();
  }

  ngOnDestroy(): void {
    // Cleanup subscriptions
    this.subscriptions.forEach(sub => sub.unsubscribe());

    // Clear time update interval
    if (this.timeUpdateInterval) {
      clearInterval(this.timeUpdateInterval);
    }
  }

  private subscribeToConnectionStatus(): void {
    const connectionSub = this.websocketService.connectionStatus.subscribe(connected => {
      this.ngZone.run(() => {
        this.isSystemActive = connected;

        // Reset performance to default values when system becomes inactive
        if (!connected) {
          this.performance = this.getDefaultPerformance();
          this.isReconnecting = false;
        } else {
          // When reconnected, reload data
          this.isReconnecting = false;
          this.loadSystemStats();
          this.loadMonitors();
        }

        this.cdr.detectChanges();
      });
    });
    this.subscriptions.push(connectionSub);
  }

  private checkReconnectionStatus(): void {
    // Update reconnection status every second
    const statusInterval = setInterval(() => {
      this.ngZone.run(() => {
        this.reconnectionStatus = this.websocketService.getReconnectionStatus();
        this.cdr.detectChanges();
      });
    }, 1000);

    // Clean up interval on destroy
    this.subscriptions.push({
      unsubscribe: () => clearInterval(statusInterval)
    } as Subscription);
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

    // Reload monitors every 30 seconds to refresh last_update times
    setInterval(() => {
      if (this.isSystemActive) {
        this.monitoringService.loadAllMonitors();
      }
    }, 30000); // Reload every 30 seconds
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

  private startTimeUpdateInterval(): void {
    // Update current time every 10 seconds to refresh relative times
    this.timeUpdateInterval = setInterval(() => {
      this.ngZone.run(() => {
        this.currentTime = new Date();
        this.cdr.detectChanges();
      });
    }, 10000); // Update every 10 seconds
  }

  private getDefaultPerformance(): SystemPerformance {
    return {
      cpu: {
        usage: 0,
        cores: 0
      },
      memory: {
        used: 0,
        total: 0,
        percentage: 0
      },
      disk: {
        read: 0,
        write: 0,
        usage: 0
      },
      network: {
        received: 0,
        sent: 0,
        bandwidth: 0
      },
      timestamp: new Date().toISOString()
    };
  }

  reconnectToServer(): void {
    console.log('🔄 User requested manual reconnection');
    this.isReconnecting = true;
    this.websocketService.resetReconnectionAttempts();
    this.websocketService.reconnect();

    // Reset reconnecting flag after 10 seconds if still not connected
    setTimeout(() => {
      if (!this.isSystemActive) {
        this.isReconnecting = false;
        this.cdr.detectChanges();
      }
    }, 10000);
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

      // Check if date is valid
      if (isNaN(date.getTime())) {
        return 'Never';
      }

      const now = this.currentTime; // Use tracked current time
      const diffMs = now.getTime() - date.getTime();

      // If timestamp is in future or invalid, show "Never"
      if (diffMs < 0) {
        return 'Never';
      }

      const diffMins = Math.floor(diffMs / 60000);

      if (diffMins < 1) return 'Just now';
      if (diffMins < 60) return `${diffMins}m ago`;
      const diffHours = Math.floor(diffMins / 60);
      if (diffHours < 24) return `${diffHours}h ago`;
      const diffDays = Math.floor(diffHours / 24);
      return `${diffDays}d ago`;
    } catch {
      return 'Never';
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

  getNetworkPercentage(): number {
    if (!this.performance?.network) return 0;
    const bandwidth = this.performance.network.bandwidth;
    const received = this.performance.network.received;

    // If bandwidth is 0 or not available, return 0 to avoid division by zero
    if (!bandwidth || bandwidth === 0) return 0;

    return (received / bandwidth) * 100;
  }
}
