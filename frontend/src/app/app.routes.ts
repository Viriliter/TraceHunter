import { Routes } from '@angular/router';

export const routes: Routes = [
  {
    path: '',
    loadComponent: () => import('./components/dashboard/dashboard.component').then(m => m.DashboardComponent)
  },
  {
    path: 'alerts',
    loadComponent: () => import('./components/alerts/alerts.component').then(m => m.AlertsComponent)
  },
  {
    path: 'monitoring',
    loadComponent: () => import('./components/monitoring/monitoring.component').then(m => m.MonitoringComponent)
  },
  {
    path: 'process-tree',
    loadComponent: () => import('./components/process-tree/process-tree.component').then(m => m.ProcessTreeComponent)
  },
  {
    path: 'settings',
    loadComponent: () => import('./components/settings/settings.component').then(m => m.SettingsComponent)
  },
  {
    path: '**',
    redirectTo: ''
  }
];
