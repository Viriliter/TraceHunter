import { Component, OnInit, OnDestroy } from '@angular/core';
import { RouterModule } from '@angular/router';
import { CommonModule } from '@angular/common';
import { Subscription } from 'rxjs';
import { WebsocketService } from '../../services/websocket.service';

@Component({
  selector: 'app-sidebar',
  standalone: true,
  imports: [RouterModule, CommonModule],
  templateUrl: './sidebar.component.html',
  styles: [`
    .sidebar {
      width: 260px;
      background: var(--card-bg);
      border-right: 1px solid var(--border-color);
      display: flex;
      flex-direction: column;
      height: 100%;
      overflow: hidden;
    }

    .nav-menu {
      flex: 1;
      padding: 1.5rem 0;
      overflow-y: auto;
      overflow-x: hidden;
      
      &::-webkit-scrollbar {
        width: 6px;
      }
      
      &::-webkit-scrollbar-track {
        background: rgba(255, 255, 255, 0.05);
      }
      
      &::-webkit-scrollbar-thumb {
        background: rgba(255, 255, 255, 0.2);
        border-radius: 3px;
        
        &:hover {
          background: rgba(255, 255, 255, 0.3);
        }
      }
    }

    .nav-item {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.875rem 1.5rem;
      color: var(--text-secondary);
      transition: all 0.3s ease;
      border-left: 3px solid transparent;
      text-decoration: none;
      cursor: pointer;
    }

    .nav-item:hover:not(.disabled) {
      background: rgba(255, 255, 255, 0.05);
      color: var(--text-primary);
    }

    .nav-item.active {
      background: rgba(37, 99, 235, 0.1);
      color: var(--primary-color);
      border-left-color: var(--primary-color);
    }

    .nav-item.active .nav-icon {
      color: var(--primary-color);
    }

    .nav-item.disabled {
      opacity: 0.4;
      cursor: not-allowed;
      pointer-events: none;
    }

    .nav-icon {
      width: 24px;
      height: 24px;
      color: currentColor;
    }

    .nav-text {
      font-weight: 500;
      font-size: 0.9375rem;
    }

    .sidebar-footer {
      padding: 1.5rem;
      border-top: 1px solid var(--border-color);
      flex-shrink: 0;
    }

    .version-info {
      display: flex;
      flex-direction: column;
      gap: 0.25rem;
    }

    .version-label {
      font-size: 0.75rem;
      color: var(--text-secondary);
      text-transform: uppercase;
      letter-spacing: 0.05em;
    }

    .version-number {
      font-size: 0.875rem;
      color: var(--text-primary);
      font-weight: 600;
    }
  `]
})
export class SidebarComponent implements OnInit, OnDestroy {
  isSystemActive = false;
  private subscription?: Subscription;

  constructor(private websocketService: WebsocketService) {}

  ngOnInit(): void {
    // Monitor WebSocket connection status to determine if system is active
    this.subscription = this.websocketService.connectionStatus.subscribe(
      connected => {
        this.isSystemActive = connected;
      }
    );
  }

  ngOnDestroy(): void {
    if (this.subscription) {
      this.subscription.unsubscribe();
    }
  }
}
