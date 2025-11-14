import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, BehaviorSubject } from 'rxjs';
import { tap } from 'rxjs/operators';

export interface AppConfig {
  application?: {
    name?: string;
    version?: string;
    environment?: string;
  };
  network?: {
    backend?: {
      host?: string;
      port?: number;
    };
    redis?: {
      host?: string;
      port?: number;
      db?: number;
    };
    frontend?: {
      host?: string;
      port?: number;
    };
  };
  logging?: {
    level?: number;
    console?: {
      enabled?: boolean;
      level?: number | null;
    };
    file?: {
      enabled?: boolean;
      path?: string;
      level?: number | null;
      max_size_mb?: number;
      backup_count?: number;
    };
    format?: string;
  };
  tasks?: {
    [key: string]: {
      enabled?: boolean;
      description?: string;
      priority?: string;
    };
  };
  whitelist?: {
    processes?: string[];
    directories?: string[];
  };
  system_indexer?: {
    enabled?: boolean;
    description?: string;
  };
  detection?: {
    entropy_threshold?: number;
    file_operation_threshold?: number;
    rapid_deletion_threshold?: number;
    time_window_seconds?: number;
    suspicion_score_alert_threshold?: number;
    enable_machine_learning?: boolean;
    process_tree_cleanup_interval?: number;
    max_events_per_process?: number;
  };
  response?: {
    auto_response_enabled?: boolean;
  };
}

@Injectable({
  providedIn: 'root'
})
export class ConfigService {
  private apiUrl = '/api/config';
  private configSubject = new BehaviorSubject<AppConfig | null>(null);
  public config$ = this.configSubject.asObservable();

  constructor(private http: HttpClient) {}

  /**
   * Load configuration from backend
   */
  loadConfig(): Observable<any> {
    return this.http.get<any>(this.apiUrl).pipe(
      tap(response => {
        if (response.success && response.config) {
          this.configSubject.next(response.config);
        }
      })
    );
  }

  /**
   * Get current configuration (synchronous)
   */
  getCurrentConfig(): AppConfig | null {
    return this.configSubject.value;
  }

  /**
   * Update configuration on backend
   */
  updateConfig(config: AppConfig): Observable<any> {
    return this.http.put<any>(this.apiUrl, config).pipe(
      tap(response => {
        if (response.success) {
          // Reload config to get the updated version
          this.loadConfig().subscribe();
        }
      })
    );
  }

  /**
   * Get default configuration
   */
  getDefaults(): Observable<any> {
    return this.http.get<any>(`${this.apiUrl}/defaults`);
  }

  /**
   * Reset configuration to defaults
   */
  resetToDefaults(): Observable<any> {
    return this.http.post<any>(`${this.apiUrl}/reset`, {}).pipe(
      tap(response => {
        if (response.success) {
          // Reload config to get the default values
          this.loadConfig().subscribe();
        }
      })
    );
  }
}
