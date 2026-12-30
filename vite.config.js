import { defineConfig } from 'vite';

// Em desenvolvimento e no preview, /api vai para o servidor (porta 3031).
const proxy = { '/api': { target: 'http://127.0.0.1:3031', changeOrigin: false } };

export default defineConfig({
  server: { proxy },
  preview: { proxy },
});
