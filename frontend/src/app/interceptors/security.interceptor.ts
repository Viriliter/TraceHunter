import { HttpInterceptorFn } from '@angular/common/http';

// Adds X-Requested-With header and enforces JSON where applicable.
export const securityInterceptor: HttpInterceptorFn = (req, next) => {
  const isApi = req.url.startsWith('/api') || req.url.includes('://') && req.url.includes('/api/');
  if (isApi) {
    const headers: Record<string, string> = { 'X-Requested-With': 'XMLHttpRequest' };
    if (!req.headers.has('Content-Type') && req.method !== 'GET') {
      headers['Content-Type'] = 'application/json';
    }
    req = req.clone({ setHeaders: headers });
  }
  return next(req);
};
