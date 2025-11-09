import { Component, OnInit, OnDestroy, ChangeDetectorRef, NgZone } from '@angular/core';
import { TitleCasePipe, CommonModule } from '@angular/common';
import { MonitoringService } from '../../services/monitoring.service';
import { WebsocketService } from '../../services/websocket.service';
import { MonitorStatus, SystemPerformance } from '../../models/alert.model';
import { Subscription } from 'rxjs';

interface ProcessInfo {
  pid: number;
  name: string;
  path: string;
  parent_pid: number;
  event_count: number;
  threat_level: string;
  cpu_percent: number;
  memory_mb: number;
  status: string;
  num_threads: number;
  creation_time: string;
  children_count: number;
}

@Component({
  selector: 'app-monitoring',
  standalone: true,
  imports: [TitleCasePipe, CommonModule],
  templateUrl: './monitoring.component.html',
  styleUrls: ['./monitoring.component.scss']
})
export class MonitoringComponent implements OnInit, OnDestroy {
  monitors: MonitorStatus[] = [];
  performance?: SystemPerformance;
  isSystemActive = false;
  topProcesses: ProcessInfo[] = [];
  selectedMonitor: MonitorStatus | null = null;
  showProcessDetails = false;
  loadingProcesses = false;
  private subscriptions: Subscription[] = [];
  private timeUpdateInterval: any;
  currentTime = new Date(); // Add current time tracker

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
    this.startTimeUpdateInterval(); // Start time update interval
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

    // Reload monitors every 30 seconds to refresh last_update times
    setInterval(() => {
      if (this.isSystemActive) {
        this.monitoringService.loadAllMonitors();
      }
    }, 30000); // Reload every 30 seconds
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

      const diffSecs = Math.floor(diffMs / 1000);

      if (diffSecs < 10) return 'Just now';
      if (diffSecs < 60) return `${diffSecs}s ago`;
      const diffMins = Math.floor(diffSecs / 60);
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

  viewMonitorDetails(monitor: MonitorStatus): void {
    this.selectedMonitor = monitor;
    this.showProcessDetails = true;

    // Fetch top active processes when opening process monitor details
    if (monitor.name === 'ProcessMonitor') {
      this.loadTopActiveProcesses();
    }
  }

  viewPerformanceDetails(resourceType: string): void {
    // Create a pseudo monitor for performance details
    this.selectedMonitor = {
      name: `${resourceType} Performance`,
      status: 'active',
      last_update: new Date().toISOString(),
      events_processed: 0
    };
    this.showProcessDetails = true;
    this.loadTopActiveProcesses();
  }

  closeProcessDetails(): void {
    this.showProcessDetails = false;
    this.selectedMonitor = null;
    this.topProcesses = [];
  }

  loadTopActiveProcesses(): void {
    this.loadingProcesses = true;
    this.monitoringService.getTopActiveProcesses().subscribe({
      next: (response) => {
        if (response.success) {
          this.topProcesses = response.processes;
        }
        this.loadingProcesses = false;
        this.cdr.detectChanges();
      },
      error: (error) => {
        console.error('Error loading top active processes:', error);
        this.loadingProcesses = false;
        this.cdr.detectChanges();
      }
    });
  }

  getThreatLevelColor(level: string): string {
    switch (level.toLowerCase()) {
      case 'critical': return '#ef4444';
      case 'high': return '#f59e0b';
      case 'medium': return '#fbbf24';
      case 'low': return '#10b981';
      default: return '#6b7280';
    }
  }

  getStatusColor(status: string): string {
    switch (status.toLowerCase()) {
      case 'running': return '#10b981';
      case 'sleeping': return '#3b82f6';
      case 'stopped': return '#ef4444';
      case 'zombie': return '#8b5cf6';
      default: return '#6b7280';
    }
  }

  formatMemory(mb: number): string {
    if (mb >= 1024) {
      return (mb / 1024).toFixed(2) + ' GB';
    }
    return mb.toFixed(2) + ' MB';
  }

  formatDateTime(dateString: string): string {
    if (!dateString) return 'Unknown';
    try {
      const date = new Date(dateString);
      return date.toLocaleString();
    } catch {
      return 'Unknown';
    }
  }
}
