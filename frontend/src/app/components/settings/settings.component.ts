import { Component, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { CommonModule } from '@angular/common';
import { ConfigService, AppConfig } from '../../services/config.service';

@Component({
  selector: 'app-settings',
  standalone: true,
  imports: [FormsModule, CommonModule],
  templateUrl: './settings.component.html',
  styleUrls: ['./settings.component.scss']
})
export class SettingsComponent implements OnInit {
  config: AppConfig = {
    response: { auto_response_enabled: false },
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

  constructor(private configService: ConfigService) {}

  ngOnInit(): void {
    this.loadSettings();
  }

  loadSettings(): void {
    this.isLoading = true;
    this.configService.loadConfig().subscribe({
      next: (response) => {
        if (response.success && response.config) {
          this.config = response.config;
          console.log('Settings loaded:', this.config);
        }
        this.isLoading = false;
      },
      error: (error) => {
        console.error('Error loading settings:', error);
        this.saveError = 'Failed to load settings';
        this.isLoading = false;
      }
    });
  }

  saveSettings(): void {
    this.isLoading = true;
    this.saveMessage = '';
    this.saveError = '';

    this.configService.updateConfig(this.config).subscribe({
      next: (response) => {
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
      error: (error) => {
        console.error('Error saving settings:', error);
        this.saveError = 'Failed to save settings. Please try again.';
        this.isLoading = false;
      }
    });
  }

  resetSettings(): void {
    if (confirm('Are you sure you want to reset all settings to defaults? This action cannot be undone.')) {
      this.isLoading = true;
      this.saveMessage = '';
      this.saveError = '';

      this.configService.resetToDefaults().subscribe({
        next: (response) => {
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
        error: (error) => {
          console.error('Error resetting settings:', error);
          this.saveError = 'Failed to reset settings. Please try again.';
          this.isLoading = false;
        }
      });
    }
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
  parseWhitelistFromTextarea(value: string): string[] {
    return value.split('\n')
      .map(s => s.trim())
      .filter(s => s.length > 0);
  }

  updateWhitelistProcesses(value: string): void {
    if (!this.config.whitelist) {
      this.config.whitelist = { processes: [], directories: [] };
    }
    this.config.whitelist.processes = this.parseWhitelistFromTextarea(value);
  }

  updateWhitelistDirectories(value: string): void {
    if (!this.config.whitelist) {
      this.config.whitelist = { processes: [], directories: [] };
    }
    this.config.whitelist.directories = this.parseWhitelistFromTextarea(value);
  }
}
