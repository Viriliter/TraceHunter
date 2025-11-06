import { Injectable } from '@angular/core';
import { io, Socket } from 'socket.io-client';
import { Observable, Subject, BehaviorSubject } from 'rxjs';

@Injectable({
  providedIn: 'root'
})
export class WebsocketService {
  private socket: Socket;
  private connectionStatus$ = new BehaviorSubject<boolean>(false);

  // Subjects for different event types
  private newAlert$ = new Subject<any>();
  private monitorUpdate$ = new Subject<any>();
  private monitorEvent$ = new Subject<any>();
  private initialAlerts$ = new Subject<any[]>();
  private initialMonitors$ = new Subject<any[]>();
  private performanceUpdate$ = new Subject<any>();
  private indexingProgress$ = new Subject<any>();

  constructor() {
    // Connect to Flask-SocketIO backend
    this.socket = io('http://localhost:4100', {
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionDelay: 1000,
      reconnectionAttempts: 10
    });

    this.setupEventListeners();
  }

  private setupEventListeners(): void {
    // Connection events
    this.socket.on('connect', () => {
      console.log('✅ WebSocket connected');
      this.connectionStatus$.next(true);

      // Request initial data when connected
      this.socket.emit('request_initial_data');
    });

    this.socket.on('disconnect', () => {
      console.log('❌ WebSocket disconnected');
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

    // Error handling
    this.socket.on('error', (error: any) => {
      console.error('WebSocket error:', error);
    });

    this.socket.on('connect_error', (error: any) => {
      console.error('WebSocket connection error:', error);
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

  // Methods to emit events
  requestInitialData(): void {
    this.socket.emit('request_initial_data');
  }

  // Disconnect
  disconnect(): void {
    if (this.socket) {
      this.socket.disconnect();
    }
  }

  // Reconnect
  reconnect(): void {
    if (this.socket) {
      this.socket.connect();
    }
  }

  // Check connection status
  isConnected(): boolean {
    return this.socket && this.socket.connected;
  }
}
