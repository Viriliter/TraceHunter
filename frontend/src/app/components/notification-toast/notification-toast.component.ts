import { Component, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { NotificationService, Notification } from '../../services/notification.service';
import { Subscription } from 'rxjs';

@Component({
  selector: 'app-notification-toast',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './notification-toast.component.html',
  styleUrls: ['./notification-toast.component.scss']
})
export class NotificationToastComponent implements OnInit, OnDestroy {
  toastNotifications: Notification[] = [];
  expandedToasts: Set<string> = new Set(); // Track which toasts are expanded
  private subscription?: Subscription;

  constructor(private notificationService: NotificationService) {}

  ngOnInit(): void {
    this.subscription = this.notificationService.toastQueue$.subscribe(
      notifications => {
        console.log('Toast component received queue update:', notifications.length, 'toasts');
        if (notifications.length > 0) {
          console.log('Toast details:', notifications.map(n => ({
            id: n.id,
            severity: n.alert.severity,
            message: n.alert.message.substring(0, 50)
          })));
        }
        this.toastNotifications = notifications;
      }
    );
  }

  ngOnDestroy(): void {
    this.subscription?.unsubscribe();
  }

  closeToast(notificationId: string): void {
    this.notificationService.removeFromToastQueue(notificationId);
    this.expandedToasts.delete(notificationId); // Clean up expanded state
  }

  toggleExpand(notificationId: string, event: Event): void {
    event.stopPropagation(); // Prevent any parent click handlers
    if (this.expandedToasts.has(notificationId)) {
      this.expandedToasts.delete(notificationId);
    } else {
      this.expandedToasts.add(notificationId);
    }
  }

  isExpanded(notificationId: string): boolean {
    return this.expandedToasts.has(notificationId);
  }

  isMessageLong(message: string): boolean {
    // Consider message long if it's more than 100 characters
    return message.length > 100;
  }

  getSeverityClass(severity: string): string {
    const severityLower = severity.toLowerCase();
    return `severity-${severityLower}`;
  }

  getSeverityIcon(severity: string): string {
    const severityLower = severity.toLowerCase();
    switch (severityLower) {
      case 'critical':
        return 'M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z';
      case 'high':
        return 'M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z';
      case 'medium':
        return 'M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z';
      case 'low':
      case 'info':
        return 'M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z';
      default:
        return 'M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9';
    }
  }
}
