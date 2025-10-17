import { Component, OnInit } from '@angular/core';
import { DecimalPipe, TitleCasePipe } from '@angular/common';
import { MonitoringService } from '../../services/monitoring.service';
import { MonitorStatus } from '../../models/alert.model';

@Component({
  selector: 'app-monitoring',
  standalone: true,
  imports: [DecimalPipe, TitleCasePipe],
  templateUrl: './monitoring.component.html',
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
