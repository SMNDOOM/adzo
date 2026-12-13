// Adzo · punto de entrada para Cloudflare Workers.
// Las páginas (carpeta public) las sirve Cloudflare directo; todo lo de /api/ pasa por el servidor.
import { onRequest } from '../functions/api/[[path]].js';

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === '/api' || url.pathname.startsWith('/api/')) return onRequest({ request, env, ctx });
    return env.ASSETS.fetch(request);
  }
};
