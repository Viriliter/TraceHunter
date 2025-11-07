import { Component, OnInit, OnDestroy } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Subscription } from 'rxjs';
import { VersionService, Credits, VersionInfo } from '../../services/version.service';

@Component({
  selector: 'app-footer',
  standalone: true,
  imports: [CommonModule],
  templateUrl: './footer.component.html',
  styles: [`
    .footer {
      background: var(--card-bg);
      border-top: 1px solid var(--border-color);
      padding: 1rem 2rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.875rem;
      color: var(--text-muted);
      flex-shrink: 0;
    }

    .footer-left {
      display: flex;
      align-items: center;
      gap: 1rem;
    }

    .footer-right {
      display: flex;
      align-items: center;
      gap: 1.5rem;
    }

    .credit-section {
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    .credit-label {
      color: var(--text-muted);
      font-weight: 500;
    }

    .author-name {
      color: var(--primary-color);
      font-weight: 600;
    }

    .github-link {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.25rem 0.75rem;
      background: rgba(59, 130, 246, 0.1);
      border-radius: 0.375rem;
      color: var(--primary-color);
      text-decoration: none;
      transition: all 0.2s;
      border: 1px solid rgba(59, 130, 246, 0.2);

      &:hover {
        background: rgba(59, 130, 246, 0.2);
        border-color: rgba(59, 130, 246, 0.4);
        transform: translateY(-1px);
      }

      svg {
        width: 16px;
        height: 16px;
      }
    }

    .version-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      padding: 0.25rem 0.75rem;
      background: rgba(16, 185, 129, 0.1);
      border: 1px solid rgba(16, 185, 129, 0.2);
      border-radius: 0.375rem;
      color: var(--success-color);
      font-weight: 600;
      font-size: 0.75rem;
      letter-spacing: 0.05em;
    }

    .license-info {
      color: var(--text-muted);
      font-size: 0.75rem;
    }

    .separator {
      width: 1px;
      height: 1rem;
      background: var(--border-color);
    }
  `]
})
export class FooterComponent implements OnInit, OnDestroy {
  credits: Credits | null = null;
  versionInfo: VersionInfo | null = null;
  private subscriptions: Subscription[] = [];

  constructor(private versionService: VersionService) {}

  ngOnInit(): void {
    // Subscribe to credits
    this.subscriptions.push(
      this.versionService.credits$.subscribe(credits => {
        this.credits = credits;
      })
    );

    // Subscribe to version info
    this.subscriptions.push(
      this.versionService.version$.subscribe(version => {
        this.versionInfo = version;
      })
    );
  }

  ngOnDestroy(): void {
    this.subscriptions.forEach(sub => sub.unsubscribe());
  }

  get currentYear(): number {
    return new Date().getFullYear();
  }
}

