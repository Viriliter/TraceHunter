import { Injectable, OnDestroy } from '@angular/core';
import { io, Socket } from 'socket.io-client';
import { Observable, Subject, BehaviorSubject, interval, Subscription } from 'rxjs';

@Injectable({
  providedIn: 'root'
})
export class WebsocketService implements OnDestroy {
  private socket!: Socket;
  private connectionStatus$ = new BehaviorSubject<boolean>(false);
  private reconnectAttempts = 0;
  private maxReconnectAttempts = 20;
  private reconnectInterval$: Subscription | null = null;
  private isManuallyDisconnected = false;

  // Subjects for different event types
  private newAlert$ = new Subject<any>();
  private monitorUpdate$ = new Subject<any>();
  private monitorEvent$ = new Subject<any>();
  private initialAlerts$ = new Subject<any[]>();
  private initialMonitors$ = new Subject<any[]>();
  private performanceUpdate$ = new Subject<any>();
  private indexingProgress$ = new Subject<any>();
  private notification$ = new Subject<any>();

  constructor() {
    this.initializeConnection();
  }

  private resolveBackendOrigin(): string {
    const loc = window.location;
    // If running on Angular dev server (4200), backend default port assumed 4100; else reuse same port
    const backendPort = (loc.port === '4200') ? '4100' : loc.port;
    const protocol = loc.protocol === 'https:' ? 'https' : 'http';
    return `${protocol}://${loc.hostname}${backendPort ? ':' + backendPort : ''}`;
  }

  private initializeConnection(): void {
    console.log('🔌 Initializing WebSocket connection...');
    const origin = this.resolveBackendOrigin();
    // Use relative path to leverage proxy in dev; specify withCredentials false to avoid sending cookies
    this.socket = io(origin, {
      path: '/socket.io',
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionDelay: 1000,
      reconnectionAttempts: 10,
      autoConnect: true,
      timeout: 5000,
      withCredentials: false
    });

    this.setupEventListeners();
    this.startConnectionMonitoring();
  }

  private startConnectionMonitoring(): void {
    // Check connection every 5 seconds if disconnected
    this.reconnectInterval$ = interval(5000).subscribe(() => {
      if (!this.isConnected() && !this.isManuallyDisconnected) {
        this.reconnectAttempts++;

        if (this.reconnectAttempts <= this.maxReconnectAttempts) {
          console.log(`🔄 Attempting to reconnect... (Attempt ${this.reconnectAttempts}/${this.maxReconnectAttempts})`);
          this.attemptReconnect();
        } else {
          console.log('❌ Max reconnection attempts reached. Please check if the server is running.');
        }
      } else if (this.isConnected()) {
        // Reset attempts counter when connected
        this.reconnectAttempts = 0;
      }
    });
  }

  private attemptReconnect(): void {
    try {
      if (!this.socket.connected) {
        this.socket.connect();
      }
    } catch (error) {
      console.error('Error during reconnection attempt:', error);
    }
  }

  private setupEventListeners(): void {
    // Connection events
    this.socket.on('connect', () => {
      console.log('✅ WebSocket connected');
      this.connectionStatus$.next(true);
      this.reconnectAttempts = 0;

      // Request initial data when connected
      this.socket.emit('request_initial_data');
    });

    this.socket.on('disconnect', (reason: string) => {
      console.log('❌ WebSocket disconnected. Reason:', reason);
      this.connectionStatus$.next(false);

      // If disconnected by server or transport close, attempt reconnection
      if (reason === 'io server disconnect' || reason === 'transport close') {
        console.log('🔄 Server disconnected. Will attempt to reconnect...');
      }
    });

    this.socket.on('connect_error', (error: any) => {
      console.error('❌ WebSocket connection error:', error.message);
      this.connectionStatus$.next(false);
    });

    this.socket.on('reconnect_attempt', (attemptNumber: number) => {
      console.log(`🔄 Reconnection attempt ${attemptNumber}...`);
    });

    this.socket.on('reconnect', (attemptNumber: number) => {
      console.log(`✅ Reconnected after ${attemptNumber} attempts`);
      this.connectionStatus$.next(true);
    });

    this.socket.on('reconnect_failed', () => {
      console.error('❌ Reconnection failed after all attempts');
      this.connectionStatus$.next(false);
    });

    // Alert events
    this.socket.on('new_alert', (alert: any) => {
      console.log('🚨 New alert received:', alert);
      this.newAlert$.next(alert);
    });

    this.socket.on('initial_alerts', (alerts: any[]) => {
      console.log('📋 Initial alerts loaded:', alerts.length);
      this.initialAlerts$.next(alerts);
    });

    // Monitor events
    this.socket.on('monitor_update', (monitor: any) => {
      console.log('📊 Monitor update:', monitor.name);
      this.monitorUpdate$.next(monitor);
    });

    this.socket.on('monitor_event', (event: any) => {
      console.log('🔍 Monitor event:', event.provider, '-', event.activity);
      this.monitorEvent$.next(event);
    });

    this.socket.on('initial_monitors', (monitors: any[]) => {
      console.log('📋 Initial monitors loaded:', monitors.length);
      this.initialMonitors$.next(monitors);
    });

    // Performance events
    this.socket.on('performance_update', (performance: any) => {
      this.performanceUpdate$.next(performance);
    });

    // Indexing progress events
    this.socket.on('indexing_progress', (progress: any) => {
      console.log('📦 Indexing progress:', progress.progress + '%', '-', progress.operation);
      this.indexingProgress$.next(progress);
    });

    // Notification events (for High and Critical severity alerts)
    this.socket.on('notification', (notification: any) => {
      console.log('🔔 Notification received:', notification);
      this.notification$.next(notification);
    });

    // Error handling
    this.socket.on('error', (error: any) => {
      console.error('WebSocket error:', error);
    });
  }

  // Observable streams
  get connectionStatus(): Observable<boolean> {
    return this.connectionStatus$.asObservable();
  }

  get newAlerts(): Observable<any> {
    return this.newAlert$.asObservable();
  }

  get monitorUpdates(): Observable<any> {
    return this.monitorUpdate$.asObservable();
  }

  get monitorEvents(): Observable<any> {
    return this.monitorEvent$.asObservable();
  }

  get initialAlerts(): Observable<any[]> {
    return this.initialAlerts$.asObservable();
  }

  get initialMonitors(): Observable<any[]> {
    return this.initialMonitors$.asObservable();
  }

  get performanceUpdates(): Observable<any> {
    return this.performanceUpdate$.asObservable();
  }

  get indexingProgress(): Observable<any> {
    return this.indexingProgress$.asObservable();
  }

  get notifications(): Observable<any> {
    return this.notification$.asObservable();
  }

  // Methods to emit events
  requestInitialData(): void {
    if (this.isConnected()) {
      this.socket.emit('request_initial_data');
    } else {
      console.warn('Cannot request initial data: WebSocket not connected');
    }
  }

  // Disconnect
  disconnect(): void {
    if (this.socket) {
      this.isManuallyDisconnected = true;
      this.socket.disconnect();

      // Stop reconnection monitoring
      if (this.reconnectInterval$) {
        this.reconnectInterval$.unsubscribe();
        this.reconnectInterval$ = null;
      }
    }
  }

  // Reconnect
  reconnect(): void {
    console.log('🔄 Manual reconnection requested...');
    this.isManuallyDisconnected = false;
    this.reconnectAttempts = 0;

    if (this.socket) {
      // Force disconnect first if already connected
      if (this.socket.connected) {
        console.log('🔌 Disconnecting existing socket...');
        this.socket.disconnect();
      }

      // Small delay to ensure clean disconnect
      setTimeout(() => {
        console.log('🔌 Reconnecting socket...');
        this.socket.connect();

        // Wait a moment and check connection status
        setTimeout(() => {
          if (this.socket.connected) {
            console.log('✅ Manual reconnection successful');
          } else {
            console.log('⏳ Connection in progress...');
          }
        }, 1000);
      }, 100);
    } else {
      // Reinitialize if socket is null
      console.log('🔧 Reinitializing socket connection...');
      this.initializeConnection();
    }

    // Ensure connection monitoring is running
    if (!this.reconnectInterval$ || this.reconnectInterval$.closed) {
      console.log('🔄 Starting connection monitoring...');
      this.startConnectionMonitoring();
    }
  }

  // Check connection status
  isConnected(): boolean {
    return this.socket && this.socket.connected;
  }

  // Get current reconnection status
  getReconnectionStatus(): { attempts: number; maxAttempts: number; canRetry: boolean } {
    return {
      attempts: this.reconnectAttempts,
      maxAttempts: this.maxReconnectAttempts,
      canRetry: this.reconnectAttempts < this.maxReconnectAttempts
    };
  }

  // Reset reconnection attempts (useful when user manually triggers reconnect)
  resetReconnectionAttempts(): void {
    this.reconnectAttempts = 0;
    console.log('🔄 Reconnection attempts counter reset');
  }

  // Clean up on service destroy
  ngOnDestroy(): void {
    if (this.reconnectInterval$) {
      this.reconnectInterval$.unsubscribe();
    }
    if (this.socket) {
      this.socket.disconnect();
    }
  }
}
