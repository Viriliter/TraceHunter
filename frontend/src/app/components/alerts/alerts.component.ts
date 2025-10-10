import { Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AlertService } from '../../services/alert.service';
import { Alert } from '../../models/alert.model';

@Component({
  selector: 'app-alerts',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="alerts-page">
      <div class="page-header">
        <div>
          <h2>Alert Management</h2>
          <p class="subtitle">Monitor and manage security alerts</p>
        </div>
        <div class="header-actions">
          <select class="filter-select" [(ngModel)]="severityFilter" (change)="applyFilters()">
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          
          <button class="btn btn-primary" (click)="clearAlerts()">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
            </svg>
            Clear All
          </button>
        </div>
      </div>

      <!-- Alert Statistics -->
      <div class="alert-stats">
        <div class="stat-item">
          <span class="stat-label">Total</span>
          <span class="stat-value">{{ alerts.length }}</span>
        </div>
        <div class="stat-item critical">
          <span class="stat-label">Critical</span>
          <span class="stat-value">{{ getCountBySeverity('critical') }}</span>
        </div>
        <div class="stat-item high">
          <span class="stat-label">High</span>
          <span class="stat-value">{{ getCountBySeverity('high') }}</span>
        </div>
        <div class="stat-item medium">
          <span class="stat-label">Medium</span>
          <span class="stat-value">{{ getCountBySeverity('medium') }}</span>
        </div>
        <div class="stat-item low">
          <span class="stat-label">Low</span>
          <span class="stat-value">{{ getCountBySeverity('low') }}</span>
        </div>
      </div>

      <!-- Alerts Table -->
      <div class="alerts-table-container">
        <table class="alerts-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Type</th>
              <th>Message</th>
              <th>Source</th>
              <th>Time</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr *ngFor="let alert of filteredAlerts" class="alert-row">
              <td>
                <span class="badge" [ngClass]="'badge-' + alert.severity">
                  {{ alert.severity }}
                </span>
              </td>
              <td>{{ alert.type }}</td>
              <td class="alert-message-cell">
                <div class="message-text">{{ alert.message }}</div>
                <div class="alert-details" *ngIf="alert.details">
                  <span *ngIf="alert.details.processName">
                    Process: {{ alert.details.processName }}
                  </span>
                  <span *ngIf="alert.details.processId">
                    PID: {{ alert.details.processId }}
                  </span>
                  <span *ngIf="alert.details.filePath">
                    Path: {{ alert.details.filePath }}
                  </span>
                </div>
              </td>
              <td>{{ alert.source }}</td>
              <td>{{ formatTime(alert.timestamp) }}</td>
              <td>
                <button class="action-btn" (click)="viewDetails(alert)" title="View Details">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                      d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                      d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
                  </svg>
                </button>
              </td>
            </tr>
            <tr *ngIf="filteredAlerts.length === 0">
              <td colspan="6" class="no-data">
                <div class="no-data-content">
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                      d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
                  </svg>
                  <p>No alerts to display</p>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- Alert Detail Modal -->
      <div class="modal" *ngIf="selectedAlert" (click)="closeModal()">
        <div class="modal-content" (click)="$event.stopPropagation()">
          <div class="modal-header">
            <h3>Alert Details</h3>
            <button class="close-btn" (click)="closeModal()">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
              </svg>
            </button>
          </div>
          <div class="modal-body">
            <div class="detail-row">
              <span class="detail-label">ID:</span>
              <span class="detail-value">{{ selectedAlert.id }}</span>
            </div>
            <div class="detail-row">
              <span class="detail-label">Severity:</span>
              <span class="badge" [ngClass]="'badge-' + selectedAlert.severity">
                {{ selectedAlert.severity }}
              </span>
            </div>
            <div class="detail-row">
              <span class="detail-label">Type:</span>
              <span class="detail-value">{{ selectedAlert.type }}</span>
            </div>
            <div class="detail-row">
              <span class="detail-label">Timestamp:</span>
              <span class="detail-value">{{ selectedAlert.timestamp }}</span>
            </div>
            <div class="detail-row">
              <span class="detail-label">Source:</span>
              <span class="detail-value">{{ selectedAlert.source }}</span>
            </div>
            <div class="detail-row full-width">
              <span class="detail-label">Message:</span>
              <span class="detail-value">{{ selectedAlert.message }}</span>
            </div>
            <div class="detail-row full-width" *ngIf="selectedAlert.details">
              <span class="detail-label">Additional Details:</span>
              <pre class="detail-value">{{ selectedAlert.details | json }}</pre>
            </div>
          </div>
        </div>
      </div>
    </div>
  `,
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

