import { Component, OnInit, OnDestroy } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';
import { Subscription } from 'rxjs';
import { ConfigService, AppConfig } from '../../services/config.service';
import { WebsocketService } from '../../services/websocket.service';
import { ValidationService, DirectoryEntry } from '../../services/validation.service';

@Component({
  selector: 'app-settings',
  standalone: true,
  imports: [FormsModule, CommonModule],
  templateUrl: './settings.component.html',
  styleUrls: ['./settings.component.scss']
})
export class SettingsComponent implements OnInit, OnDestroy {
  config: AppConfig = {
    response: { auto_response_enabled: false },
    system_indexer: { enabled: true },
    detection: {
      entropy_threshold: 7.0,
      file_operation_threshold: 50,
      rapid_deletion_threshold: 20,
      time_window_seconds: 10,
      suspicion_score_alert_threshold: 70.0,
      enable_machine_learning: false
    },
    tasks: {},
    logging: {
      level: 0,
      console: { enabled: true, level: null },
      file: { enabled: false, path: 'logs/application.log', level: null, max_size_mb: 10, backup_count: 5 }
    },
    whitelist: {
      processes: [],
      directories: []
    }
  };

  isLoading = false;
  saveMessage = '';
  saveError = '';
  isSystemActive = false;
  private systemStatusSubscription?: Subscription;

  // Validation state
  configConstraints: Record<string, any> = {};
  pathValidationState: Map<string, { valid: boolean; message: string; checking: boolean }> = new Map();
  validationErrors: Map<string, string> = new Map();

  // Directory browser
  showDirectoryBrowser = false;
  // Allow browser to be used for processes (files), directories, and the log file picker
  browserType: 'process' | 'directory' | 'log' = 'directory';
  browserEntries: DirectoryEntry[] = [];
  currentBrowserPath = '';
  browserLoading = false;

  // Cache for directory entries to avoid redundant API calls
  private directoryCache = new Map<string, { entries: DirectoryEntry[], timestamp: number }>();
  private readonly CACHE_DURATION = 30000; // 30 seconds cache

  // Browser capability detection
  private get supportsNativeFilePicker(): boolean {
    // Check if we're running in Electron or a browser that exposes file.path
    // In standard browsers (Edge, Chrome, Firefox), file.path is not available
    // We can detect this by checking if we're in Electron environment
    return !!(window as any).electron || (navigator.userAgent.includes('Electron'));
  }

  // Optimized filtering with memoization
  private _cachedFilteredEntries: DirectoryEntry[] | null = null;
  private _lastBrowserType: 'process' | 'directory' | 'log' | null = null;
  private _lastEntriesLength: number = 0;

  // Get filtered entries based on browser type
  get filteredBrowserEntries(): DirectoryEntry[] {
    if (!this.browserEntries || this.browserEntries.length === 0) return [];

    // Return cached result if nothing changed
    if (this._cachedFilteredEntries &&
        this._lastBrowserType === this.browserType &&
        this._lastEntriesLength === this.browserEntries.length) {
      return this._cachedFilteredEntries;
    }

    // Update cache tracking
    this._lastBrowserType = this.browserType;
    this._lastEntriesLength = this.browserEntries.length;

    // For directory picker, show only directories (most common case, optimize first)
    if (this.browserType === 'directory') {
      this._cachedFilteredEntries = this.browserEntries.filter(entry => entry.is_directory);
      return this._cachedFilteredEntries;
    }

    // For log file picker, show all files and directories
    if (this.browserType === 'log') {
      this._cachedFilteredEntries = this.browserEntries;
      return this._cachedFilteredEntries;
    }

    // For process picker, show only executable files and directories
    // Pre-compile the executable extensions set for faster lookup
    const executableExts = new Set(['exe', 'dll', 'sys', 'bat', 'cmd']);
    this._cachedFilteredEntries = this.browserEntries.filter(entry => {
      if (entry.is_directory) return true;
      // Get extension from name (avoiding multiple splits)
      const lastDot = entry.name.lastIndexOf('.');
      if (lastDot === -1) return false;
      const ext = entry.name.substring(lastDot + 1).toLowerCase();
      return executableExts.has(ext);
    });

    return this._cachedFilteredEntries;
  }

  // Safe accessor for detection settings so template typechecker sees a non-null object
  get detection() {
    if (!this.config.detection) {
      this.config.detection = {
        entropy_threshold: 7.0,
        file_operation_threshold: 50,
        rapid_deletion_threshold: 20,
        time_window_seconds: 10,
        suspicion_score_alert_threshold: 70.0,
        enable_machine_learning: false
      } as any;
    }
    return this.config.detection as any;
  }

  constructor(
    private configService: ConfigService,
    private websocketService: WebsocketService,
    private validationService: ValidationService
  ) {}

  ngOnInit(): void {
    this.loadSettings();

    // Monitor system status
    this.systemStatusSubscription = this.websocketService.connectionStatus.subscribe(connected => {
      this.isSystemActive = connected;

      if (!connected && !this.saveError) {
        this.saveError = 'System is currently inactive. Settings cannot be modified until the system is active.';
      } else if (connected && this.saveError?.includes('System is currently inactive')) {
        this.saveError = '';
      }
    });

    // Load validation constraints
    this.validationService.getConfigConstraints().subscribe({
      next: response => {
        if (response.success) {
          this.configConstraints = response.constraints;
        }
      },
      error: _error => {
        console.error('Error loading constraints:', _error);
      }
    });
  }

  ngOnDestroy(): void {
    if (this.systemStatusSubscription) {
      this.systemStatusSubscription.unsubscribe();
    }
  }

  loadSettings(): void {
    this.isLoading = true;
    this.configService.loadConfig().subscribe({
      next: response => {
        if (response.success && response.config) {
          this.config = response.config;
          console.log('Settings loaded:', this.config);
        }
        this.isLoading = false;
      },
      error: _error => {
        console.error('Error loading settings:', _error);
        this.saveError = 'Failed to load settings';
        this.isLoading = false;
      }
    });
  }

  saveSettings(): void {
    if (!this.isSystemActive) {
      this.saveError = 'Cannot save settings while system is inactive.';
      return;
    }

    this.isLoading = true;
    this.saveMessage = '';
    this.saveError = '';

    this.configService.updateConfig(this.config).subscribe({
      next: response => {
        if (response.success) {
          this.saveMessage = 'Settings saved successfully!';
          console.log('Settings saved:', this.config);

          // Clear message after 3 seconds
          setTimeout(() => {
            this.saveMessage = '';
          }, 3000);
        } else {
          this.saveError = response.error || 'Failed to save settings';
        }
        this.isLoading = false;
      },
      error: _error => {
        console.error('Error saving settings:', _error);
        this.saveError = 'Failed to save settings. Please try again.';
        this.isLoading = false;
      }
    });
  }

  resetSettings(): void {
    if (!this.isSystemActive) {
      this.saveError = 'Cannot reset settings while the system is inactive.';
      return;
    }

    if (confirm('Are you sure you want to reset all settings to defaults? This action cannot be undone.')) {
      this.isLoading = true;
      this.saveMessage = '';
      this.saveError = '';

      this.configService.resetToDefaults().subscribe({
        next: response => {
          if (response.success) {
            this.saveMessage = 'Settings reset to defaults successfully!';
            console.log('Settings reset to defaults');

            // Reload the settings
            this.loadSettings();

            // Clear message after 3 seconds
            setTimeout(() => {
              this.saveMessage = '';
            }, 3000);
          } else {
            this.saveError = response.error || 'Failed to reset settings';
          }
          this.isLoading = false;
        },
        error: _error => {
          console.error('Error resetting settings:', _error);
          this.saveError = 'Failed to reset settings. Please try again.';
          this.isLoading = false;
        }
      });
    }
  }

  // Number validation
  validateNumberInput(value: number, key: string): void {
    const constraint = this.configConstraints[key];
    if (constraint) {
      const result = this.validationService.validateNumber(value, constraint.min, constraint.max);
      if (!result.valid) {
        this.validationErrors.set(key, result.message);
      } else {
        this.validationErrors.delete(key);
      }
    }
  }

  // Whitelist management
  getProcessList(): string[] {
    return this.config.whitelist?.processes || [];
  }

  getDirectoryList(): string[] {
    return this.config.whitelist?.directories || [];
  }

  // Helper methods to handle both old format (string) and new format (object)
  getProcessPath(process: any): string {
    if (typeof process === 'string') {
      return process; // Old format
    }
    return process?.path || ''; // New format
  }

  getProcessName(process: any): string {
    if (typeof process === 'string') {
      // Extract name from path for old format
      return process.split('\\').pop() || process;
    }
    return process?.name || ''; // New format
  }

  getProcessDisplayText(process: any): string {
    if (typeof process === 'string') {
      return process; // Old format
    }
    // New format - show detailed info
    const parts = [];
    if (process?.name) parts.push(`Name: ${process.name}`);
    if (process?.path) parts.push(`Path: ${process.path}`);
    if (process?.sha256) parts.push(`sha256: ${process.sha256}`);
    if (process?.is_signed !== undefined) parts.push(`Signed: ${process.is_signed ? 'Yes' : 'No'}`);
    if (process?.signer) parts.push(`Signer: ${process.signer}`);
    return parts.join('\n');
  }

  // Path validation
  validatePath(path: string, type: 'process' | 'directory' | 'file'): void {
    if (!path || !path.trim()) return;

    this.pathValidationState.set(path, { valid: false, message: 'Checking...', checking: true });

    this.validationService.validatePath(path, type).subscribe({
      next: result => {
        this.pathValidationState.set(path, {
          valid: result.valid,
          message: result.message,
          checking: false
        });
      },
      error: _error => {
        this.pathValidationState.set(path, {
          valid: false,
          message: 'Validation failed',
          checking: false
        });
      }
    });
  }

  validateAllWhitelistPaths(): void {
    // Validate all process paths
    this.getProcessList().forEach(path => {
      if (path && path.trim()) {
        this.validatePath(path, 'process');
      }
    });

    // Validate all directory paths
    this.getDirectoryList().forEach(path => {
      if (path && path.trim()) {
        this.validatePath(path, 'directory');
      }
    });
  }

  isPathValid(path: string): boolean {
    const state = this.pathValidationState.get(path);
    return state?.valid === true && !state.checking;
  }

  isPathInvalid(path: string): boolean {
    const state = this.pathValidationState.get(path);
    return state?.valid === false && !state.checking;
  }

  isPathChecking(path: string): boolean {
    const state = this.pathValidationState.get(path);
    return state?.checking === true;
  }

  // Directory browser
  openDirectoryBrowser(initialPath?: string): void {
    this.showDirectoryBrowser = true;
    this.browserLoading = true;

    // Default to user's Documents folder instead of C:\
    // If no initial path provided, try to get Documents folder from backend
    let path = initialPath;
    if (!path) {
      // Request backend to provide default path (Documents folder)
      path = ''; // Empty string will tell backend to use user's home/Documents
    }

    this.validationService.browseDirectory(path).subscribe({
      next: result => {
        if (result.success) {
          this.currentBrowserPath = result.current_path;
          this.browserEntries = result.entries;
        }
        this.browserLoading = false;
      },
      error: _error => {
        console.error('Error browsing directory:', _error);
        this.browserLoading = false;
      }
    });
  }

  navigateToParent(): void {
    if (!this.currentBrowserPath) return;

    // Use the parent_path from the backend response if we stored it, or calculate it
    // For now, let's just send the current path to the backend and let it calculate the parent
    // This is more reliable than trying to parse Windows paths in the frontend

    // Simple check: if we're at a drive root (e.g., "C:\"), don't go up
    if (this.currentBrowserPath.match(/^[A-Z]:\\?$/i)) {
      // Already at drive root, can't go higher
      return;
    }

    // Let the backend handle parent directory calculation by sending current path
    // and then using the parent_path from the response
    this.browserLoading = true;
    this.validationService.browseDirectory(this.currentBrowserPath).subscribe({
      next: result => {
        if (result.success && result.parent_path) {
          // Navigate to the parent path
          this.openDirectoryBrowser(result.parent_path);
        } else {
          // No parent available, we're at the root
          this.browserLoading = false;
        }
      },
      error: _error => {
        console.error('Error navigating to parent:', _error);
        this.browserLoading = false;
      }
    });
  }

  selectBrowserEntry(entry: DirectoryEntry): void {
    if (entry.is_directory) {
      // Navigate into directory
      this.openDirectoryBrowser(entry.path);
    } else if (this.browserType === 'process') {
      // Select file for process (add to whitelist)
      this.selectPath(entry.path);
    } else if (this.browserType === 'log') {
      // Selecting a file for the log path
      // Ensure logging/file objects exist and update via a local reference so TS can narrow types
      if (!this.config.logging) {
        this.config.logging = { level: 0, console: { enabled: true, level: null }, file: { enabled: false, path: '', level: null, max_size_mb: 10, backup_count: 5 } } as any;
      }
      const logFile = (this.config.logging as any).file || ((this.config.logging as any).file = { enabled: false, path: '', level: null, max_size_mb: 10, backup_count: 5 });
      logFile.path = entry.path;
      // validate selected file path
      this.validatePath(entry.path, 'file');
      this.closeDirectoryBrowser();
    }
  }

  selectCurrentDirectory(): void {
    if (this.browserType === 'directory') {
      this.selectPath(this.currentBrowserPath);
    } else if (this.browserType === 'log') {
      // When picking a log path and user selects the current directory, set the path to the directory
      if (!this.config.logging) {
        this.config.logging = { level: 0, console: { enabled: true, level: null }, file: { enabled: false, path: '', level: null, max_size_mb: 10, backup_count: 5 } } as any;
      }
      const logFile = (this.config.logging as any).file || ((this.config.logging as any).file = { enabled: false, path: '', level: null, max_size_mb: 10, backup_count: 5 });
      logFile.path = this.currentBrowserPath;
      this.validatePath(this.currentBrowserPath, 'file');
      this.closeDirectoryBrowser();
    }
  }

  // When selecting a path from the browser, append as a new whitelist entry (no in-place replace)
  selectPath(path: string): void {
    if (!this.config.whitelist) {
      this.config.whitelist = { processes: [], directories: [] };
    }

    if (this.browserType === 'process') {
      // Use new API endpoint to add process with SHA256 hash
      this.validationService.addProcessToWhitelist(path).subscribe({
        next: (result) => {
          if (result.success) {
            console.log('Process added with SHA256 hash:', result.process?.sha256);
            this.saveMessage = `Process added successfully`;
            this.saveError = '';
            // Reload configuration to get updated whitelist
            this.loadSettings();
          } else {
            this.saveError = result.error || 'Failed to add process';
            this.saveMessage = '';
          }
        },
        error: (err) => {
          console.error('Error adding process to whitelist:', err);
          this.saveError = 'Failed to add process to whitelist';
          this.saveMessage = '';
        }
      });
    } else {
      if (!this.config.whitelist.directories) {
        this.config.whitelist.directories = [];
      }
      if (!this.config.whitelist.directories.includes(path)) {
        this.config.whitelist.directories.push(path);
        this.validatePath(path, 'directory');
      }
    }

    // close
    this.closeDirectoryBrowser();
  }

  // Trigger native file input for Log file (used by template button)
  openLogFileBrowserFromInput(): void {
    // Check browser capability first - if native picker not supported, use fallback directly
    if (!this.supportsNativeFilePicker) {
      this.browserType = 'log';
      this.openDirectoryBrowser(this.config?.logging?.file?.path || 'C:\\');
      return;
    }

    // Use native file picker for Electron environment
    const el = document.getElementById('logFileInput') as HTMLInputElement | null;
    if (el) {
      el.value = '';
      this.browserType = 'log';
      el.click();
    } else {
      // fallback to built-in browser modal
      this.browserType = 'log';
      this.openDirectoryBrowser(this.config?.logging?.file?.path || 'C:\\');
    }
  }

  closeDirectoryBrowser(): void {
    this.showDirectoryBrowser = false;
    this.browserEntries = [];
    this.currentBrowserPath = '';
  }

  // Helper methods for working with the configuration
  getTaskEnabled(taskName: string): boolean {
    return this.config.tasks?.[taskName]?.enabled ?? false;
  }

  setTaskEnabled(taskName: string, enabled: boolean): void {
    if (!this.config.tasks) {
      this.config.tasks = {};
    }
    if (!this.config.tasks[taskName]) {
      this.config.tasks[taskName] = {};
    }
    this.config.tasks[taskName].enabled = enabled;
  }

  getTaskDescription(taskName: string): string {
    return this.config.tasks?.[taskName]?.description ?? '';
  }

  // Helper methods for whitelist parsing
  // parseWhitelistFromTextarea removed — not used anywhere in template or code.

  // Template-compatible add/remove wrappers
  addWhitelistProcess(): void {
    // Check browser capability first - if native picker not supported, use fallback directly
    if (!this.supportsNativeFilePicker) {
      this.browserType = 'process';
      // Always start from default location (Documents), not from last process path
      this.openDirectoryBrowser();
      return;
    }

    // Use native file picker for Electron environment
    const el = document.getElementById('processFileInput') as HTMLInputElement | null;
    if (el) {
      el.value = '';
      this.browserType = 'process';
      el.click();
    } else {
      // fallback to custom browser
      this.browserType = 'process';
      this.openDirectoryBrowser();
    }
  }

  addWhitelistDirectory(): void {
    // Check browser capability first - if native picker not supported, use fallback directly
    if (!this.supportsNativeFilePicker) {
      this.browserType = 'directory';
      // Always start from default location (Documents), not from last directory path
      this.openDirectoryBrowser();
      return;
    }

    // Use native directory picker for Electron environment
    const el = document.getElementById('directoryPickerInput') as HTMLInputElement | null;
    if (el) {
      el.value = '';
      // Set non-standard attributes programmatically so Angular template doesn't warn but the
      // native picker still supports selecting directories in Chromium/Electron.
      try {
        el.setAttribute('webkitdirectory', '');
        el.setAttribute('directory', '');
      } catch (e) {
        // ignore if environment disallows
      }
      this.browserType = 'directory';
      el.click();
    } else {
      this.browserType = 'directory';
      this.openDirectoryBrowser();
    }
  }

  removeWhitelistProcess(processName: string): void {
    if (!this.config.whitelist?.processes) return;

    // Use the API endpoint to remove process by name
    this.validationService.removeProcessFromWhitelist(processName).subscribe({
      next: (result) => {
        if (result.success) {
          console.log('Process removed:', processName);
          this.saveMessage = 'Process removed successfully';
          this.saveError = '';
          // Reload configuration to get updated whitelist
          this.loadSettings();
        } else {
          this.saveError = result.error || 'Failed to remove process';
          this.saveMessage = '';
        }
      },
      error: (err) => {
        console.error('Error removing process:', err);
        this.saveError = 'Failed to remove process from whitelist';
        this.saveMessage = '';
      }
    });
  }

  removeWhitelistDirectory(path: string): void {
    if (!this.config.whitelist?.directories) return;
    const idx = this.config.whitelist.directories.indexOf(path);
    if (idx >= 0) {
      this.config.whitelist.directories.splice(idx, 1);
      this.validateAllWhitelistPaths();
    }
  }

  // Spinbox increment/decrement helpers used by the template
  incrementValue(key: string, step: number, max?: number): void {
    // Keys live under config.detection
    if (!this.config.detection) return;
    const cur = (this.config.detection as any)[key];
    if (typeof cur !== 'number') return;
    let newVal = cur + step;
    if (typeof max === 'number') newVal = Math.min(newVal, max);
    // If step is fractional, round to a reasonable number of decimals (max 3)
    const decimals = (step.toString().split('.')?.[1] || '').length;
    (this.config.detection as any)[key] = decimals ? Number(newVal.toFixed(Math.min(decimals, 3))) : Math.round(newVal);
    // Validate number against constraints (if available)
    this.validateNumberInput((this.config.detection as any)[key], key);
  }

  decrementValue(key: string, step: number, min?: number): void {
    if (!this.config.detection) return;
    const cur = (this.config.detection as any)[key];
    if (typeof cur !== 'number') return;
    let newVal = cur - step;
    if (typeof min === 'number') newVal = Math.max(newVal, min);
    // If step is fractional, round to a reasonable number of decimals (max 3)
    const decimals = (step.toString().split('.')?.[1] || '').length;
    (this.config.detection as any)[key] = decimals ? Number(newVal.toFixed(Math.min(decimals, 3))) : Math.round(newVal);
    // Validate number against constraints (if available)
    this.validateNumberInput((this.config.detection as any)[key], key);
  }

  // Handlers for native file inputs
  onProcessFilePicked(event: Event): void {
    const input = event.target as HTMLInputElement;
    if (!input || !input.files || input.files.length === 0) return;
    const file = input.files[0] as any;

    // Try to obtain an absolute path (available in Electron via file.path). If unavailable, fall back.
    if (file.path) {
      const path = file.path as string;
      // Use new API endpoint to add process with SHA256 hash
      this.validationService.addProcessToWhitelist(path).subscribe({
        next: (result) => {
          if (result.success) {
            console.log('Process added with SHA256 hash:', result.process?.sha256);
            this.saveMessage = `Process added successfully with SHA256 hash`;
            this.saveError = '';
            // Reload configuration to get updated whitelist
            this.loadSettings();
          } else {
            this.saveError = result.error || 'Failed to add process to whitelist';
            this.saveMessage = '';
          }
        },
        error: (err) => {
          console.error('Error adding process to whitelist:', err);
          this.saveError = 'Failed to add process to whitelist';
          this.saveMessage = '';
        }
      });
    } else {
      // Browser doesn't expose an absolute path; fall back to custom browser
      this.saveMessage = 'Using built-in file browser (native picker not supported in this browser)...';
      this.saveError = '';
      // small delay so user sees the message before fallback
      setTimeout(() => {
        this.saveMessage = '';
        this.browserType = 'process';
        this.openDirectoryBrowser();
      }, 500);
    }

    // clear the input so the same file can be picked again if needed
    input.value = '';
  }

  onDirectoryPicked(event: Event): void {
    const input = event.target as HTMLInputElement;
    if (!input || !input.files || input.files.length === 0) return;
    const file0 = input.files[0] as any;

    let dirPath: string | null = null;

    // If running in Electron/Chromium with .path and .webkitRelativePath, compute the absolute root directory
    if (file0.path && file0.webkitRelativePath) {
      const relative = (file0.webkitRelativePath as string).replace(/\//g, '\\');
      // remove the relative portion from the full path
      dirPath = (file0.path as string).slice(0, (file0.path as string).length - relative.length);
      // strip trailing separator
      if (dirPath.endsWith('\\') || dirPath.endsWith('/')) dirPath = dirPath.slice(0, -1);
    } else if (file0.path) {
      // If only a single file path is provided, use its directory
      dirPath = (file0.path as string).replace(/\\[^\\]+$/, '');
    }

    if (dirPath) {
      if (!this.config.whitelist) this.config.whitelist = { processes: [], directories: [] };
      if (!this.config.whitelist.directories) this.config.whitelist.directories = [];
      if (!this.config.whitelist.directories.includes(dirPath)) {
        this.config.whitelist.directories.push(dirPath);
        this.validatePath(dirPath, 'directory');
      }
      this.saveError = '';
    } else {
      this.saveMessage = 'Using built-in directory browser (native picker not supported in this browser)...';
      this.saveError = '';
      setTimeout(() => {
        this.saveMessage = '';
        this.browserType = 'directory';
        this.openDirectoryBrowser();
      }, 500);
    }

    input.value = '';
  }

  onLogFilePicked(event: Event): void {
    const input = event.target as HTMLInputElement;
    if (!input || !input.files || input.files.length === 0) return;
    const file = input.files[0] as any;

    if (!this.config.logging) this.config.logging = { level: 0, console: { enabled: true, level: null }, file: { enabled: false, path: '', level: null, max_size_mb: 10, backup_count: 5 } } as any;
    const logObj = (this.config.logging as any).file || ((this.config.logging as any).file = { enabled: false, path: '', level: null, max_size_mb: 10, backup_count: 5 });

    if (file.path) {
      logObj.path = file.path as string;
      this.validatePath(logObj.path, 'file');
      this.saveError = '';
    } else {
      // Non-Electron browsers cannot provide absolute path; fall back to built-in browser
      this.saveMessage = 'Using built-in file browser (native picker not supported in this browser)...';
      this.saveError = '';
      setTimeout(() => {
        this.saveMessage = '';
        this.browserType = 'log';
        this.openDirectoryBrowser(this.config?.logging?.file?.path || 'C:\\');
      }, 500);
    }

    input.value = '';
  }
}
