import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [CommonModule],
  template: `
    <header class="header">
      <div class="header-content">
        <div class="logo-section">
          <svg class="logo-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
              d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
          </svg>
          <h1 class="app-title">Ransomware Detector</h1>
        </div>
        
        <div class="header-actions">
          <div class="status-indicator" [class.active]="isSystemActive">
            <span class="status-dot"></span>
            <span class="status-text">{{ isSystemActive ? 'System Active' : 'System Inactive' }}</span>
          </div>
          
          <button class="notification-btn" [class.has-alerts]="unreadAlerts > 0">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
                d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" />
            </svg>
            <span class="notification-badge" *ngIf="unreadAlerts > 0">{{ unreadAlerts }}</span>
          </button>
        </div>
      </div>
    </header>
  `,
  styles: [`
    .header {
      background: var(--card-bg);
      border-bottom: 1px solid var(--border-color);
      position: sticky;
      top: 0;
      z-index: 100;
    }

    .header-content {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 1rem 2rem;
      max-width: 100%;
    }

    .logo-section {
      display: flex;
      align-items: center;
      gap: 1rem;
    }

    .logo-icon {
      width: 32px;
      height: 32px;
      color: var(--primary-color);
    }

    .app-title {
      font-size: 1.5rem;
      font-weight: 700;
      margin: 0;
      background: linear-gradient(135deg, var(--primary-color), #60a5fa);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      background-clip: text;
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 1.5rem;
    }

    .status-indicator {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.5rem 1rem;
      background: rgba(239, 68, 68, 0.1);
      border-radius: 9999px;
      border: 1px solid rgba(239, 68, 68, 0.3);

      &.active {
        background: rgba(16, 185, 129, 0.1);
        border-color: rgba(16, 185, 129, 0.3);

        .status-dot {
          background: var(--success-color);
          box-shadow: 0 0 8px var(--success-color);
        }

        .status-text {
          color: var(--success-color);
        }
      }
    }

    .status-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--danger-color);
      box-shadow: 0 0 8px var(--danger-color);
      animation: pulse 2s infinite;
    }

    .status-text {
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--danger-color);
    }

    @keyframes pulse {
      0%, 100% {
        opacity: 1;
      }
      50% {
        opacity: 0.5;
      }
    }

    .notification-btn {
      position: relative;
      background: none;
      border: none;
      padding: 0.5rem;
      border-radius: 8px;
      transition: background 0.3s ease;

      svg {
        width: 24px;
        height: 24px;
        color: var(--text-secondary);
      }

      &:hover {
        background: rgba(255, 255, 255, 0.05);
      }

      &.has-alerts svg {
        color: var(--warning-color);
      }
    }

    .notification-badge {
      position: absolute;
      top: 4px;
      right: 4px;
      background: var(--danger-color);
      color: white;
      font-size: 0.625rem;
      font-weight: 700;
      padding: 2px 6px;
      border-radius: 9999px;
      min-width: 18px;
      text-align: center;
    }
  `]
})
export class HeaderComponent {
  isSystemActive = true;
  unreadAlerts = 3;
}

