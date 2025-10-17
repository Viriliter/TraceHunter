import { Injectable } from '@angular/core';
import { io, Socket } from 'socket.io-client';
import { Observable, Subject } from 'rxjs';

@Injectable({
  providedIn: 'root'
})
export class WebsocketService {
  private socket: Socket;
  private connectionStatus$ = new Subject<boolean>();

  // Subjects for different event types
  private newAlert$ = new Subject<any>();
  private monitorUpdate$ = new Subject<any>();
  private initialAlerts$ = new Subject<any[]>();
  private initialMonitors$ = new Subject<any[]>();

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

    this.socket.on('connection_response', (data: any) => {
      console.log('Connection response:', data);
    });

    // Alert events
    this.socket.on('new_alert', (alert: any) => {
      console.log('🚨 New alert received:', alert);
      this.newAlert$.next(alert);
    });

    this.socket.on('initial_alerts', (alerts: any[]) => {
      console.log('📋 Initial alerts received:', alerts.length);
      this.initialAlerts$.next(alerts);
    });

    // Monitor events
    this.socket.on('monitor_update', (monitor: any) => {
      console.log('📊 Monitor update received:', monitor);
      this.monitorUpdate$.next(monitor);
    });

    this.socket.on('initial_monitors', (monitors: any[]) => {
      console.log('🖥️ Initial monitors received:', monitors.length);
      this.initialMonitors$.next(monitors);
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

  get initialAlerts(): Observable<any[]> {
    return this.initialAlerts$.asObservable();
  }

  get initialMonitors(): Observable<any[]> {
    return this.initialMonitors$.asObservable();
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

