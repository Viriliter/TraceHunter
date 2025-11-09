import { Injectable } from '@angular/core';
import { BehaviorSubject, Observable } from 'rxjs';
import { Alert } from '../models/alert.model';

export interface Notification {
  id: string;
  alert: Alert;
  timestamp: Date;
  read: boolean;
  showToast?: boolean;
}

@Injectable({
  providedIn: 'root'
})
export class NotificationService {
  private notifications = new BehaviorSubject<Notification[]>([]);
  private unreadCount = new BehaviorSubject<number>(0);
  private toastQueue = new BehaviorSubject<Notification[]>([]);

  notifications$ = this.notifications.asObservable();
  unreadCount$ = this.unreadCount.asObservable();
  toastQueue$ = this.toastQueue.asObservable();

  constructor() {
    this.requestNotificationPermission();
  }

  private requestNotificationPermission(): void {
    if ('Notification' in window && Notification.permission === 'default') {
      Notification.requestPermission().then(permission => {
        console.log('Notification permission:', permission);
      });
    }
  }

  addNotification(alert: Alert, markAsRead: boolean = false): void {
    console.log('📬 addNotification called:', {
      alert_id: alert.id,
      severity: alert.severity,
      markAsRead: markAsRead,
      message: alert.message.substring(0, 50)
    });

    // Check if notification with same ID already exists to prevent duplicates
    const current = this.notifications.value;

    const notification: Notification = {
      id: alert.id || this.generateId(),
      alert: alert,
      timestamp: new Date(alert.timestamp),
      read: markAsRead,
      showToast: !markAsRead
    };

    this.notifications.next([notification, ...current]);
    this.updateUnreadCount();

    console.log('Current notifications count:', this.notifications.value.length);
    console.log('Unread count:', this.unreadCount.value);

    // Add to toast queue only if it should show toast
    if (!markAsRead) {
      console.log('Adding to toast queue...');
      this.addToToastQueue(notification);

      // Show browser notification for High and Critical severity alerts
      if (this.isHighPriorityAlert(alert)) {
        console.log('High priority alert - showing browser notification');
        this.showBrowserNotification(alert);
      }
    } else {
      console.log('Skipping toast - marked as read');
    }
  }

  private isHighPriorityAlert(alert: Alert): boolean {
    const severity = alert.severity.toLowerCase();
    return severity === 'high' || severity === 'critical';
  }

  private showBrowserNotification(alert: Alert): void {
    if ('Notification' in window && Notification.permission === 'granted') {
      const title = `${alert.severity.toUpperCase()} Alert: ${alert.type}`;
      const options: NotificationOptions = {
        body: alert.message,
        icon: '/assets/icons/alert-icon.png',
        badge: '/assets/icons/badge-icon.png',
        tag: alert.id,
        requireInteraction: alert.severity.toLowerCase() === 'critical', // Critical alerts stay until dismissed
        data: alert
      };

      try {
        const notification = new Notification(title, options);

        notification.onclick = () => {
          window.focus();
          notification.close();
          // Navigate to alerts page or show alert details
        };

        // Auto-close non-critical notifications after 10 seconds
        if (alert.severity.toLowerCase() !== 'critical') {
          setTimeout(() => notification.close(), 10000);
        }
      } catch (error) {
        console.error('Error showing browser notification:', error);
      }
    }
  }

  markAsRead(notificationId: string): void {
    const notifications = this.notifications.value.map(n =>
      n.id === notificationId ? { ...n, read: true } : n
    );
    this.notifications.next(notifications);
    this.updateUnreadCount();
  }

  markAllAsRead(): void {
    const notifications = this.notifications.value.map(n => ({ ...n, read: true }));
    this.notifications.next(notifications);
    this.updateUnreadCount();
  }

  deleteNotification(notificationId: string): void {
    const notifications = this.notifications.value.filter(n => n.id !== notificationId);
    this.notifications.next(notifications);
    this.updateUnreadCount();
  }

  clearAllNotifications(): void {
    this.notifications.next([]);
    this.updateUnreadCount();
  }

  private updateUnreadCount(): void {
    const count = this.notifications.value.filter(n => !n.read).length;
    this.unreadCount.next(count);
  }

  private addToToastQueue(notification: Notification): void {
    const current = this.toastQueue.value;
    this.toastQueue.next([...current, notification]);

    // Auto-remove from toast queue after 5 seconds
    setTimeout(() => {
      this.removeFromToastQueue(notification.id);
    }, 5000);
  }

  removeFromToastQueue(notificationId: string): void {
    const queue = this.toastQueue.value.filter(n => n.id !== notificationId);
    this.toastQueue.next(queue);
  }

  private generateId(): string {
    return `notification-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
  }

  getUnreadCount(): number {
    return this.unreadCount.value;
  }

  getAllNotifications(): Notification[] {
    return this.notifications.value;
  }
}
