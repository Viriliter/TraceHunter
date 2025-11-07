import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, BehaviorSubject } from 'rxjs';
import { tap, map } from 'rxjs/operators';

export interface VersionInfo {
  version: string;
  author: string;
  github: string;
  project_name: string;
  license: string;
  description: string;
  history: Array<{
    version: string;
    date: string;
    changes: string[];
  }>;
}

export interface Credits {
  author: string;
  github: string;
  license: string;
}

export interface VersionResponse {
  success: boolean;
  version: VersionInfo;
  credits: Credits;
}

@Injectable({
  providedIn: 'root'
})
export class VersionService {
  private apiUrl = '/api/version';
  private versionSubject = new BehaviorSubject<VersionInfo | null>(null);
  private creditsSubject = new BehaviorSubject<Credits | null>(null);

  public version$ = this.versionSubject.asObservable();
  public credits$ = this.creditsSubject.asObservable();

  constructor(private http: HttpClient) {
    this.loadVersionInfo();
  }

  /**
   * Load version and credit information from backend
   */
  loadVersionInfo(): void {
    this.http.get<VersionResponse>(this.apiUrl).pipe(
      tap(response => {
        if (response.success) {
          this.versionSubject.next(response.version);
          this.creditsSubject.next(response.credits);
        }
      })
    ).subscribe({
      error: (error) => {
        console.error('Error loading version info:', error);
      }
    });
  }

  /**
   * Get version information
   */
  getVersionInfo(): Observable<VersionResponse> {
    return this.http.get<VersionResponse>(this.apiUrl);
  }

  /**
   * Get current version string as observable
   */
  getVersion(): Observable<string> {
    return this.version$.pipe(
      map(versionInfo => versionInfo?.version || '1.0.0')
    );
  }

  /**
   * Get current version string synchronously
   */
  getCurrentVersion(): string | null {
    return this.versionSubject.value?.version || null;
  }

  /**
   * Get credits information
   */
  getCredits(): Credits | null {
    return this.creditsSubject.value;
  }
}
