import { readFile } from 'node:fs/promises';

export async function registerAdminWeb(app) {
  // Fixed allowlist, no path interpolation or directory listing.
  const assets = [
    ['/admin/', 'index.html', 'text/html; charset=utf-8'],
    ['/admin/style.css', 'style.css', 'text/css; charset=utf-8'],
    ['/admin/app.js', 'app.js', 'text/javascript; charset=utf-8']
  ];
  for (const [url, file, type] of assets) {
    const content = await readFile(new URL('../admin-web/'+file,import.meta.url));
    app.get(url, async (_,reply) => reply
      .header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
      .header('X-Frame-Options','DENY')
      .header('Referrer-Policy','no-referrer')
      .header('Permissions-Policy','camera=(), microphone=(), geolocation=()')
      .header('Cross-Origin-Opener-Policy','same-origin')
      .header('Cross-Origin-Resource-Policy','same-origin')
      .type(type).send(content));
  }
  app.get('/admin',async(_,reply)=>reply.redirect('/admin/'));
}
