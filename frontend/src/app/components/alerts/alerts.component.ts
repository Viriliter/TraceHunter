import { Component, OnInit } from '@angular/core';
import { NgClass, JsonPipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AlertService } from '../../services/alert.service';
import { Alert } from '../../models/alert.model';

@Component({
  selector: 'app-alerts',
  standalone: true,
  imports: [NgClass, JsonPipe, FormsModule],
  templateUrl: './alerts.component.html',
  styleUrls: ['./alerts.component.scss']
})
export class AlertsComponent implements OnInit {
  alerts: Alert[] = [];
  filteredAlerts: Alert[] = [];
  severityFilter = '';
  selectedAlert: Alert | null = null;

  constructor(private alertService: AlertService) {}

  ngOnInit(): void {
    this.alertService.alerts$.subscribe(alerts => {
      this.alerts = alerts;
      this.applyFilters();
    });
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
      this.alerts = [];
      this.filteredAlerts = [];
    }
  }

  viewDetails(alert: Alert): void {
    this.selectedAlert = alert;
  }

  closeModal(): void {
    this.selectedAlert = null;
  }

  formatTime(timestamp: string): string {
    try {
      const date = new Date(timestamp);
      return date.toLocaleString();
    } catch {
      return timestamp;
    }
  }
}
