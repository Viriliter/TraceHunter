import { Component } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { HeaderComponent } from './components/header/header.component';
import { SidebarComponent } from './components/sidebar/sidebar.component';
import { IndexingOverlayComponent } from './components/indexing-overlay/indexing-overlay.component';
import { NotificationToastComponent } from './components/notification-toast/notification-toast.component';
import { FooterComponent } from './components/footer/footer.component';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [RouterOutlet, HeaderComponent, SidebarComponent, IndexingOverlayComponent, NotificationToastComponent, FooterComponent],
  templateUrl: './app.component.html',
  styles: [`
    .app-container {
      height: 100vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .main-layout {
      display: flex;
      flex: 1;
      overflow: hidden;
      min-height: 0;
    }

    .main-content {
      flex: 1;
      overflow: hidden;
      background: var(--dark-bg);
    }
  `]
})
export class AppComponent {
  title = 'TraceHunter';
}
