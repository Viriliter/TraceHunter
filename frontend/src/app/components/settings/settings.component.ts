import { Component } from '@angular/core';
import { FormsModule } from '@angular/forms';

@Component({
  selector: 'app-settings',
  standalone: true,
  imports: [FormsModule],
  templateUrl: './settings.component.html',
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
