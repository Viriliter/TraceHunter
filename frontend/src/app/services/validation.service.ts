import { Injectable } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

export interface ValidationConstraint {
  type: string | string[];
  min?: number;
  max?: number;
  description: string;
}

export interface PathValidationResult {
  success: boolean;
  valid: boolean;
  message: string;
  metadata: {
    exists: boolean;
    normalized_path: string;
    is_file?: boolean;
    is_dir?: boolean;
    is_absolute?: boolean;
  };
}

export interface WhitelistValidation {
  success: boolean;
  validation: {
    processes: Array<{
      path: string;
      valid: boolean;
      message: string;
      metadata: any;
    }>;
    directories: Array<{
      path: string;
      valid: boolean;
      message: string;
      metadata: any;
    }>;
    valid: boolean;
  };
}

export interface DirectoryEntry {
  name: string;
  path: string;
  is_directory: boolean;
  is_file: boolean;
}

export interface DirectoryBrowseResult {
  success: boolean;
  current_path: string;
  parent_path: string | null;
  entries: DirectoryEntry[];
}

@Injectable({
  providedIn: 'root'
})
export class ValidationService {
  private apiUrl = '/api';

  constructor(private http: HttpClient) {}

  /**
   * Get configuration constraints from backend
   */
  getConfigConstraints(): Observable<{ success: boolean; constraints: Record<string, ValidationConstraint> }> {
    return this.http.get<any>(`${this.apiUrl}/config/constraints`);
  }

  /**
   * Validate a single path
   */
  validatePath(path: string, type: 'file' | 'directory' | 'process' = 'file'): Observable<PathValidationResult> {
    return this.http.post<PathValidationResult>(`${this.apiUrl}/validate/path`, { path, type });
  }

  /**
   * Validate whitelist paths
   */
  validateWhitelist(processes: string[], directories: string[]): Observable<WhitelistValidation> {
    return this.http.post<WhitelistValidation>(`${this.apiUrl}/validate/whitelist`, {
      processes,
      directories
    });
  }

  /**
   * Browse directory
   */
  browseDirectory(path: string): Observable<DirectoryBrowseResult> {
    return this.http.post<DirectoryBrowseResult>(`${this.apiUrl}/browse/directory`, { path });
  }

  /**
   * Client-side validation for numeric ranges
   */
  validateNumber(value: number, min?: number, max?: number): { valid: boolean; message: string } {
    if (min !== undefined && value < min) {
      return { valid: false, message: `Value must be at least ${min}` };
    }
    if (max !== undefined && value > max) {
      return { valid: false, message: `Value must be at most ${max}` };
    }
    return { valid: true, message: '' };
  }
}

