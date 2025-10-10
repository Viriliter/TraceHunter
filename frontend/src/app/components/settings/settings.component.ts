import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';

@Component({
  selector: 'app-settings',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <div class="settings-page">
      <div class="page-header">
        <div>
          <h2>Settings</h2>
          <p class="subtitle">Configure ransomware detection and monitoring settings</p>
        </div>
      </div>

      <!-- Detection Settings -->
      <div class="settings-section">
        <h3 class="section-title">Detection Settings</h3>
        <div class="settings-card">
          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Real-time Protection</label>
              <p class="setting-description">Enable continuous monitoring for ransomware activity</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.realtimeProtection">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Auto Quarantine</label>
              <p class="setting-description">Automatically isolate suspicious files</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.autoQuarantine">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Process Termination</label>
              <p class="setting-description">Automatically terminate malicious processes</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.processTermination">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Sensitivity Level</label>
              <p class="setting-description">Detection sensitivity threshold</p>
            </div>
            <select class="setting-select" [(ngModel)]="settings.sensitivityLevel">
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
            </select>
          </div>
        </div>
      </div>

      <!-- Monitor Settings -->
      <div class="settings-section">
        <h3 class="section-title">Monitor Configuration</h3>
        <div class="settings-card">
          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">File System Monitor</label>
              <p class="setting-description">Monitor file system changes</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.monitors.filesystem">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">I/O Monitor</label>
              <p class="setting-description">Track disk input/output operations</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.monitors.io">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Entropy Monitor</label>
              <p class="setting-description">Analyze file entropy for encryption detection</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.monitors.entropy">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Registry Monitor</label>
              <p class="setting-description">Monitor Windows registry changes</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.monitors.registry">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Process Monitor</label>
              <p class="setting-description">Track process creation and behavior</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.monitors.process">
              <span class="toggle-slider"></span>
            </label>
          </div>
        </div>
      </div>

      <!-- Notification Settings -->
      <div class="settings-section">
        <h3 class="section-title">Notifications</h3>
        <div class="settings-card">
          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Desktop Notifications</label>
              <p class="setting-description">Show system notifications for alerts</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.notifications.desktop">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Email Alerts</label>
              <p class="setting-description">Send email notifications for critical alerts</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.notifications.email">
              <span class="toggle-slider"></span>
            </label>
          </div>

          <div class="setting-item">
            <div class="setting-info">
              <label class="setting-label">Sound Alerts</label>
              <p class="setting-description">Play sound for new alerts</p>
            </div>
            <label class="toggle">
              <input type="checkbox" [(ngModel)]="settings.notifications.sound">
              <span class="toggle-slider"></span>
            </label>
          </div>
        </div>
      </div>

      <!-- Actions -->
      <div class="settings-actions">
        <button class="btn btn-primary" (click)="saveSettings()">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" 
              d="M8 7H5a2 2 0 00-2 2v9a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-3m-1 4l-3 3m0 0l-3-3m3 3V4" />
          </svg>
          Save Settings
        </button>
        <button class="btn btn-secondary" (click)="resetSettings()">
          Reset to Defaults
        </button>
      </div>
    </div>
  `,
  styleUrls: ['./settings.component.scss']
})
export class SettingsComponent {
  settings = {
    realtimeProtection: true,
    autoQuarantine: true,
    processTermination: false,
    sensitivityLevel: 'medium',
    monitors: {
      filesystem: true,
      io: true,
      entropy: false,
      registry: false,
      process: true
    },
    notifications: {
      desktop: true,
      email: false,
      sound: true
    }
  };

  saveSettings(): void {
    // TODO: Implement API call to save settings
    console.log('Saving settings:', this.settings);
    alert('Settings saved successfully!');
  }

  resetSettings(): void {
    if (confirm('Are you sure you want to reset all settings to defaults?')) {
      this.settings = {
        realtimeProtection: true,
        autoQuarantine: true,
        processTermination: false,
        sensitivityLevel: 'medium',
        monitors: {
          filesystem: true,
          io: true,
          entropy: false,
          registry: false,
          process: true
        },
        notifications: {
          desktop: true,
          email: false,
          sound: true
        }
      };
    }
  }
}

