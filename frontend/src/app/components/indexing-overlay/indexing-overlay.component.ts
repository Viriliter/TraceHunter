import { Component, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { WebsocketService } from '../../services/websocket.service';
import { Subscription, interval } from 'rxjs';

@Component({
  selector: 'app-indexing-overlay',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="indexing-overlay" *ngIf="isIndexing || showOverlay">
      <div class="indexing-container">
        <div class="indexing-icon">
          <svg class="spinner" viewBox="0 0 50 50">
            <circle class="path" cx="25" cy="25" r="20" fill="none" stroke-width="4"></circle>
          </svg>
        </div>
        
        <h2>{{ complete ? 'System Ready' : 'Initializing System' }}</h2>
        
        <!-- Current Step Badge -->
        <div class="step-badge" *ngIf="currentStep && !complete">
          <span class="step-text">{{ currentStep }}</span>
        </div>
        
        <div class="progress-bar">
          <div class="progress-fill" [style.width.%]="progress"></div>
        </div>
        
        <p class="progress-text">{{ progress.toFixed(0) }}%</p>
        <p class="operation-text">{{ currentOperation }}</p>
        
        <div class="index-stats" *ngIf="stats && !complete">
          <div class="stat-item" *ngIf="stats.total_folders > 0">
            <span class="stat-value">{{ stats.total_folders }}</span>
            <span class="stat-label">Folders</span>
          </div>
          <div class="stat-item" *ngIf="stats.total_executables > 0">
            <span class="stat-value">{{ stats.total_executables }}</span>
            <span class="stat-label">Total Executables</span>
          </div>
        </div>
        
        <div class="index-stats" *ngIf="indexCounts && complete">
          <div class="stat-item">
            <span class="stat-value">{{ indexCounts.processes }}</span>
            <span class="stat-label">Processes</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ indexCounts.executables }}</span>
            <span class="stat-label">Executables</span>
          </div>
          <div class="stat-item">
            <span class="stat-value">{{ indexCounts.folders }}</span>
            <span class="stat-label">Folders</span>
          </div>
        </div>
        
        <p class="info-text" *ngIf="!complete">
          Please wait while the system indexes folders and processes...
        </p>
        
        <button 
          *ngIf="complete" 
          class="continue-btn"
          (click)="closeOverlay()">
          Continue
        </button>
      </div>
    </div>
  `,
  styles: [`
    .indexing-overlay {
      position: fixed;
      top: 0;
      left: 0;
      right: 0;
      bottom: 0;
      background: rgba(10, 15, 30, 0.98);
      backdrop-filter: blur(10px);
      display: flex;
      align-items: center;
      justify-content: center;
      z-index: 9999;
      animation: fadeIn 0.3s ease-in;
    }

    @keyframes fadeIn {
      from { opacity: 0; }
      to { opacity: 1; }
    }

    .indexing-container {
      background: linear-gradient(145deg, #1a1f3a, #252d50);
      border: 2px solid rgba(59, 130, 246, 0.3);
      border-radius: 20px;
      padding: 40px;
      max-width: 600px;
      width: 90%;
      text-align: center;
      box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
    }

    .indexing-icon {
      margin-bottom: 20px;
    }

    .spinner {
      width: 60px;
      height: 60px;
      animation: rotate 2s linear infinite;
    }

    .spinner .path {
      stroke: #3b82f6;
      stroke-linecap: round;
      animation: dash 1.5s ease-in-out infinite;
    }

    @keyframes rotate {
      100% { transform: rotate(360deg); }
    }

    @keyframes dash {
      0% {
        stroke-dasharray: 1, 150;
        stroke-dashoffset: 0;
      }
      50% {
        stroke-dasharray: 90, 150;
        stroke-dashoffset: -35;
      }
      100% {
        stroke-dasharray: 90, 150;
        stroke-dashoffset: -124;
      }
    }

    h2 {
      color: #fff;
      font-size: 24px;
      margin-bottom: 15px;
      font-weight: 600;
    }

    .step-badge {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      background: rgba(59, 130, 246, 0.2);
      border: 1px solid rgba(59, 130, 246, 0.4);
      border-radius: 20px;
      padding: 8px 20px;
      margin-bottom: 20px;
      animation: pulse 2s ease-in-out infinite;
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.7; }
    }

    .step-icon {
      font-size: 16px;
    }

    .step-text {
      color: #3b82f6;
      font-weight: 600;
      font-size: 14px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }

    .progress-bar {
      width: 100%;
      height: 10px;
      background: rgba(255, 255, 255, 0.1);
      border-radius: 10px;
      overflow: hidden;
      margin-bottom: 10px;
    }

    .progress-fill {
      height: 100%;
      background: linear-gradient(90deg, #3b82f6, #2563eb);
      border-radius: 10px;
      transition: width 0.3s ease;
      box-shadow: 0 0 10px rgba(59, 130, 246, 0.5);
    }

    .progress-text {
      color: #3b82f6;
      font-size: 18px;
      font-weight: 600;
      margin: 10px 0 5px 0;
    }

    .operation-text {
      color: rgba(255, 255, 255, 0.7);
      font-size: 14px;
      margin-bottom: 15px;
      min-height: 20px;
      text-align: left;
    }

    .current-file {
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      background: rgba(0, 0, 0, 0.3);
      border-radius: 8px;
      padding: 10px 15px;
      margin: 15px 0;
      border-left: 3px solid #3b82f6;
    }

    .file-icon {
      font-size: 16px;
      flex-shrink: 0;
    }

    .file-name {
      color: rgba(255, 255, 255, 0.9);
      font-size: 13px;
      font-family: 'Courier New', monospace;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      max-width: 400px;
    }

    .index-stats {
      display: flex;
      justify-content: space-around;
      margin: 20px 0;
      padding: 20px;
      background: rgba(0, 0, 0, 0.2);
      border-radius: 10px;
      gap: 15px;
    }

    .stat-item {
      display: flex;
      flex-direction: column;
      gap: 5px;
      flex: 1;
    }

    .stat-value {
      color: #3b82f6;
      font-size: 20px;
      font-weight: 700;
    }

    .stat-label {
      color: rgba(255, 255, 255, 0.6);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }

    .info-text {
      color: rgba(255, 255, 255, 0.5);
      font-size: 13px;
      margin-top: 15px;
    }

    .continue-btn {
      margin-top: 20px;
      padding: 12px 40px;
      background: linear-gradient(135deg, #3b82f6, #2563eb);
      color: white;
      border: none;
      border-radius: 8px;
      font-size: 16px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.3s ease;
      box-shadow: 0 4px 15px rgba(59, 130, 246, 0.4);
    }

    .continue-btn:hover {
      transform: translateY(-2px);
      box-shadow: 0 6px 20px rgba(59, 130, 246, 0.6);
    }
  `]
})
export class IndexingOverlayComponent implements OnInit, OnDestroy {
  isIndexing = false;
  complete = false;
  showOverlay = false;
  progress = 0;
  currentOperation = 'Initializing...';
  currentStep = '';
  currentFile = '';
  stats: any = null;
  indexCounts: any = null;

  private subscriptions: Subscription[] = [];
  private pollInterval: Subscription | null = null;

  constructor(
    private websocketService: WebsocketService,
    private http: HttpClient
  ) {}

  ngOnInit() {
    // Check initial indexing status
    this.checkIndexingStatus();

    // Subscribe to real-time indexing progress via WebSocket
    const progressSub = this.websocketService.indexingProgress.subscribe(
      (progress: any) => {
        this.isIndexing = !progress.complete;
        this.complete = progress.complete;
        this.progress = progress.progress || 0;
        this.currentOperation = progress.operation || '';
        this.currentStep = progress.step || '';
        this.currentFile = progress.current_file || '';
        this.stats = progress.stats || null;
        this.showOverlay = true;

        // Auto-hide overlay after 2 seconds when complete
        if (this.complete && this.progress >= 100) {
          setTimeout(() => {
            this.showOverlay = false;
          }, 3000);
        }
      }
    );
    this.subscriptions.push(progressSub);

    // Poll for status every 2 seconds during indexing
    this.pollInterval = interval(2000).subscribe(() => {
      if (this.isIndexing || !this.complete) {
        this.checkIndexingStatus();
      }
    });
  }

  ngOnDestroy() {
    this.subscriptions.forEach(sub => sub.unsubscribe());
    if (this.pollInterval) {
      this.pollInterval.unsubscribe();
    }
  }

  checkIndexingStatus() {
    this.http.get<any>('http://localhost:4100/api/indexing/status')
      .subscribe({
        next: (response) => {
          if (response.success) {
            this.isIndexing = response.indexing;
            this.complete = response.complete;
            this.progress = response.progress || 0;
            this.currentOperation = response.current_operation || '';
            this.currentStep = response.step || '';
            this.currentFile = response.current_file || '';
            this.stats = response.stats || null;
            this.indexCounts = response.index_counts;

            // Show overlay if indexing or not complete
            if (this.isIndexing || !this.complete) {
              this.showOverlay = true;
            }
          }
        },
        error: (err) => {
          console.error('Error checking indexing status:', err);
        }
      });
  }

  closeOverlay() {
    this.showOverlay = false;
  }
}
