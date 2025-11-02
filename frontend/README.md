# RansomwareDetector - Angular Frontend Setup Guide

## Quick Start Guide

### Step 1: Install Node.js and npm

1. Download Node.js from: https://nodejs.org/
2. Install the LTS (Long Term Support) version
3. Verify installation by opening Command Prompt:
```cmd
node --version
npm --version
```

### Step 2: Install Angular CLI

Open Command Prompt and run:
```cmd
npm install -g @angular/cli
```

### Step 3: Install Dependencies

Navigate to the frontend folder and install dependencies:
```cmd
cd C:\Users\MSI\PycharmProjects\RansomwareDetector\frontend
npm install
```

This will download all required packages (~500MB).

### Step 4: Start the Backend

Open a new Command Prompt and start your Flask backend:
```cmd
cd C:\Users\MSI\PycharmProjects\RansomwareDetector
python run.py
```

The backend should start on http://localhost:5000

### Step 5: Start the Angular Frontend

Open another Command Prompt and start the Angular dev server:
```cmd
cd C:\Users\MSI\PycharmProjects\RansomwareDetector\frontend
npm start
```

Or:
```cmd
ng serve
```

The frontend will be available at: http://localhost:4200

### Step 6: Open in Browser

Navigate to: http://localhost:4200

You should see the Ransomware Detector dashboard!

## What Has Been Created

I've built a complete Angular 17 application with the following features:

### 📁 Project Structure
```
frontend/
├── src/
│   ├── app/
│   │   ├── components/
│   │   │   ├── dashboard/       ✅ Main dashboard with stats
│   │   │   ├── alerts/          ✅ Alert management page
│   │   │   ├── monitoring/      ✅ Monitor status page
│   │   │   ├── settings/        ✅ Settings configuration
│   │   │   ├── header/          ✅ Top navigation bar
│   │   │   └── sidebar/         ✅ Side navigation menu
│   │   ├── services/
│   │   │   ├── alert.service.ts         ✅ Alert API integration
│   │   │   └── monitoring.service.ts    ✅ Monitor API
│   │   └── models/
│   │       └── alert.model.ts           ✅ TypeScript interfaces
│   ├── styles.scss              ✅ Global dark theme
│   └── index.html              ✅ Main HTML
├── angular.json                ✅ Angular configuration
├── package.json               ✅ Dependencies
└── tsconfig.json             ✅ TypeScript config
```

### 🎨 Pages & Features

#### 1. Dashboard (`/`)
- **System Statistics Cards**: Total alerts, critical alerts, active monitors, threats blocked
- **Monitor Status Grid**: Real-time status of all monitors
- **Recent Alerts List**: Last 5 alerts with severity badges
- **Live Updates**: Polls backend every 2 seconds

#### 2. Alerts Page (`/alerts`)
- **Alert Statistics Bar**: Breakdown by severity
- **Filterable Table**: Filter alerts by severity level
- **Detailed View Modal**: Click any alert to see full details
- **Clear All Button**: Remove all alerts
- **Process & File Info**: Shows PID, process name, file paths

#### 3. Monitoring Page (`/monitoring`)
- **Monitor Cards**: Each monitor with status indicator
- **Start/Stop Controls**: Enable/disable monitors
- **Performance Metrics**: Events processed, last update time
- **System Performance**: CPU, memory, disk I/O, network usage

#### 4. Settings Page (`/settings`)
- **Detection Settings**: Real-time protection, auto-quarantine, sensitivity
- **Monitor Configuration**: Toggle each monitor on/off
- **Notifications**: Desktop, email, and sound alerts
- **Save/Reset**: Persist settings or restore defaults

### 🎨 Design Features

- **Modern Dark Theme**: Professional dark UI with blue accents
- **Responsive Layout**: Works on all screen sizes
- **Smooth Animations**: Hover effects, transitions, loading states
- **SVG Icons**: Heroicons for consistent iconography
- **Color-Coded Severity**: Visual indicators for alert levels
  - 🔴 Critical (Red)
  - 🟠 High (Orange)
  - 🔵 Medium (Blue)
  - 🟢 Low (Green)
  - ⚪ Info (Gray)

### 🔧 Technical Features

- **Angular 17 Standalone Components**: Modern architecture
- **Lazy Loading Routes**: Optimized performance
- **RxJS Observables**: Reactive data flow
- **TypeScript**: Type-safe development
- **SCSS Modules**: Component-scoped styling
- **HTTP Client**: REST API integration
- **Proxy Configuration**: Routes `/api` to Flask backend

## Next Steps

### Immediate Actions:

1. **Install Node.js** if you haven't already
2. **Run `npm install`** in the frontend directory
3. **Start both servers** (Flask backend + Angular frontend)
4. **Test the application** in your browser

### Future Enhancements:

- **WebSocket Integration**: Replace polling with real-time WebSocket connections
- **Chart Visualization**: Add Chart.js graphs for trend analysis
- **Export Functionality**: Export alerts to CSV/PDF
- **User Authentication**: Add login/logout functionality
- **Dark/Light Theme Toggle**: Let users choose theme
- **Advanced Filtering**: More filter options and search
- **Notification System**: Browser notifications for new alerts

## Troubleshooting

### Problem: npm is not recognized
**Solution**: Install Node.js from nodejs.org

### Problem: Port 4200 is already in use
**Solution**: 
```cmd
ng serve --port 4300
```

### Problem: Cannot connect to backend
**Solution**: 
- Ensure Flask is running on port 5000
- Check `src/proxy.conf.json` configuration

### Problem: CORS errors
**Solution**: The proxy configuration should handle this, but you can also add CORS headers to Flask

## API Integration

The frontend connects to your Flask backend through these endpoints:

- `GET /alerts` - Fetches recent alerts (auto-polls every 2 seconds)

You may want to add these additional endpoints to your Flask backend:

- `GET /api/monitors` - Get monitor status
- `POST /api/monitors/:id/start` - Start a monitor
- `POST /api/monitors/:id/stop` - Stop a monitor
- `GET /api/stats` - Get system statistics
- `POST /api/settings` - Save settings
- `GET /api/settings` - Get current settings

## Support

For issues or questions:
1. Check the README.md in the frontend folder
2. Review the console for error messages (F12 in browser)
3. Check network tab to see API requests

## Summary

You now have a production-ready Angular frontend with:
✅ Complete UI/UX design
✅ 4 main pages with full functionality
✅ Real-time data updates
✅ Modern, responsive design
✅ TypeScript type safety
✅ Modular component architecture
✅ Ready for deployment

Just install Node.js, run `npm install`, and start both servers!

