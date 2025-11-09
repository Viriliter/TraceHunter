import { Component, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Router } from '@angular/router';
import { Subscription } from 'rxjs';
import { WebsocketService } from '../../services/websocket.service';
import { NotificationService } from '../../services/notification.service';
import { NotificationPanelComponent } from '../notification-panel/notification-panel.component';
import { VersionService } from '../../services/version.service';

@Component({
  selector: 'app-header',
  standalone: true,
  imports: [CommonModule, NotificationPanelComponent],
  templateUrl: './header.component.html',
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
      padding: 1rem 2rem 0.5rem 1rem;
      max-width: 100%;
    }

    .logo-section {
      display: flex;
      align-items: center;
      gap: 1rem;
      cursor: pointer;
      padding: 0.5rem 1rem;
      border-radius: 12px;
      transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
      position: relative;
      overflow: hidden;

      &::before {
        content: '';
        position: absolute;
        inset: 0;
        background: linear-gradient(135deg, rgba(37, 99, 235, 0.1), rgba(96, 165, 250, 0.1));
        opacity: 0;
        transition: opacity 0.3s ease;
        border-radius: 12px;
      }

      &:hover {
        transform: translateY(-2px);
        background: rgba(37, 99, 235, 0.05);
        
        &::before {
          opacity: 1;
        }

        .logo-svg path {
          fill: var(--primary-color);
          filter: drop-shadow(0 0 8px rgba(37, 99, 235, 0.5));
        }

        .app-title {
          transform: scale(1.02);
          text-shadow: 0 0 20px rgba(37, 99, 235, 0.3);
        }

        .app-subtitle {
          color: var(--text-primary);
        }
      }

      &:active {
        transform: translateY(0);
      }

      &:focus-visible {
        outline: 2px solid var(--primary-color);
        outline-offset: 2px;
      }
    }

    .logo-svg {
      transition: all 0.3s ease;
      filter: drop-shadow(0 2px 4px rgba(0, 0, 0, 0.2));

      path {
        transition: all 0.3s ease;
      }
    }

    .title-wrapper {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
    }

    .app-title {
      font-size: 1.5rem;
      font-weight: 700;
      margin: 0;
      background: linear-gradient(135deg, var(--primary-color), #60a5fa);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      background-clip: text;
      transition: all 0.3s ease;
      letter-spacing: -0.02em;
    }

    .app-subtitle {
      font-size: 0.75rem;
      font-weight: 500;
      color: var(--text-muted);
      letter-spacing: 0.05em;
      text-transform: uppercase;
      transition: color 0.3s ease;
    }

    .logo-icon {
      width: 32px;
      height: 32px;
      color: var(--primary-color);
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

    .version-badge {
      background: var(--primary-color);
      color: white;
      font-size: 0.75rem;
      font-weight: 500;
      padding: 2px 8px;
      border-radius: 9999px;
      display: inline-flex;
      align-items: center;
      gap: 4px;

      .version-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: white;
        animation: pulse 2s infinite;
      }
    }
  `]
})
export class HeaderComponent implements OnInit, OnDestroy {
  isSystemActive = true;
  unreadAlerts = 0;
  isWebSocketConnected = false;
  showNotificationPanel = false;
  currentVersion: string | null = null;
  private subscription?: Subscription;
  private notificationSubscription?: Subscription;
  private versionSubscription?: Subscription;

  constructor(
    private websocketService: WebsocketService,
    private notificationService: NotificationService,
    private versionService: VersionService,
    private router: Router
  ) {}

  ngOnInit(): void {
    // Monitor WebSocket connection status
    this.subscription = this.websocketService.connectionStatus.subscribe(
      connected => {
        this.isWebSocketConnected = connected;
        this.isSystemActive = connected;
      }
    );

    // Monitor unread notification count
    this.notificationSubscription = this.notificationService.unreadCount$.subscribe(
      count => {
        this.unreadAlerts = count;
      }
    );

    // Get current app version
    this.versionSubscription = this.versionService.getVersion().subscribe(
      version => {
        this.currentVersion = version;
      }
    );
  }

  ngOnDestroy(): void {
    this.subscription?.unsubscribe();
    this.notificationSubscription?.unsubscribe();
    this.versionSubscription?.unsubscribe();
  }

  toggleNotificationPanel(): void {
    this.showNotificationPanel = !this.showNotificationPanel;
  }

  closeNotificationPanel(): void {
    this.showNotificationPanel = false;
  }

  navigateToDashboard(): void {
    this.router.navigate(['/']);
  }
}
