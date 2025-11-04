import { Component, OnInit, OnDestroy, ChangeDetectorRef, NgZone } from '@angular/core';
import { TitleCasePipe } from '@angular/common';
import { MonitoringService } from '../../services/monitoring.service';
import { MonitorStatus, SystemPerformance } from '../../models/alert.model';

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

  constructor(
    private monitoringService: MonitoringService,
    private cdr: ChangeDetectorRef,
    private ngZone: NgZone
  ) {}

  ngOnInit(): void {
    // Refresh monitor list on component initialization (including page refresh)
    this.monitoringService.loadAllMonitors();

    this.loadMonitors();
    this.startPerformanceMonitoring();
  }

  ngOnDestroy(): void {
    // Cleanup handled by Angular automatically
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
}
