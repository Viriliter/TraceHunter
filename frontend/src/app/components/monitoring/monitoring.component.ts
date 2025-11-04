import { Component, OnInit, OnDestroy, ChangeDetectorRef, NgZone } from '@angular/core';
import { TitleCasePipe } from '@angular/common';
import { MonitoringService } from '../../services/monitoring.service';
import { WebsocketService } from '../../services/websocket.service';
import { MonitorStatus, SystemPerformance } from '../../models/alert.model';
import { Subscription } from 'rxjs';

@Component({
  selector: 'app-monitoring',
  standalone: true,
  imports: [TitleCasePipe],
  templateUrl: './monitoring.component.html',
  styleUrls: ['./monitoring.component.scss']
})
export class MonitoringComponent implements OnInit, OnDestroy {
  monitors: MonitorStatus[] = [];
  performance?: SystemPerformance;
  isSystemActive = false;
  private subscriptions: Subscription[] = [];

  constructor(
    private monitoringService: MonitoringService,
    private websocketService: WebsocketService,
    private cdr: ChangeDetectorRef,
    private ngZone: NgZone
  ) {}

  ngOnInit(): void {
    // Refresh monitor list on component initialization (including page refresh)
    this.monitoringService.loadAllMonitors();

    // Subscribe to connection status FIRST to get initial state
    this.subscribeToConnectionStatus();

    this.loadMonitors();
    this.startPerformanceMonitoring();
  }

  ngOnDestroy(): void {
    // Cleanup subscriptions
    this.subscriptions.forEach(sub => sub.unsubscribe());
  }

  private subscribeToConnectionStatus(): void {
    const connectionSub = this.websocketService.connectionStatus.subscribe(connected => {
      this.ngZone.run(() => {
        this.isSystemActive = connected;

        // Reset performance to default values when system becomes inactive
        if (!connected) {
          this.performance = this.getDefaultPerformance();
        }

        this.cdr.detectChanges();
      });
    });
    this.subscriptions.push(connectionSub);
  }

  private loadMonitors(): void {
    this.monitoringService.getMonitorStatus().subscribe(monitors => {
      this.monitors = monitors;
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

  formatTime(timestamp: string | null): string {
    if (!timestamp) {
      return 'Never';
    }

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

  getNetworkPercentage(): number {
    if (!this.performance?.network) return 0;
    const bandwidth = this.performance.network.bandwidth;
    const received = this.performance.network.received;

    // If bandwidth is 0 or not available, return 0 to avoid division by zero
    if (!bandwidth || bandwidth === 0) return 0;

    return (received / bandwidth) * 100;
  }

  startMonitor(monitor: MonitorStatus): void {
    this.monitoringService.startMonitor(monitor.name).subscribe({
      next: (response) => {
        console.log(`Monitor ${monitor.name} started successfully`);
        // Reload monitors to get updated status
        this.monitoringService.loadAllMonitors();
      },
      error: (error) => {
        console.error(`Error starting monitor ${monitor.name}:`, error);
        alert(`Failed to start ${monitor.name}: ${error.error?.error || error.message}`);
      }
    });
  }

  stopMonitor(monitor: MonitorStatus): void {
    this.monitoringService.stopMonitor(monitor.name).subscribe({
      next: (response) => {
        console.log(`Monitor ${monitor.name} stopped successfully`);
        // Reload monitors to get updated status
        this.monitoringService.loadAllMonitors();
      },
      error: (error) => {
        console.error(`Error stopping monitor ${monitor.name}:`, error);
        alert(`Failed to stop ${monitor.name}: ${error.error?.error || error.message}`);
      }
    });
  }

  isMonitorRunning(monitor: MonitorStatus): boolean {
    return monitor.status === 'active' || monitor.status === 'stale';
  }
}
