import { defineConfig } from 'vite';
import solidPlugin from 'vite-plugin-solid';

export default defineConfig({
  plugins: [solidPlugin()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:9095',
      '/-': 'http://127.0.0.1:9095',
      '/metrics': 'http://127.0.0.1:9095',
    },
  },
  build: {
    target: 'esnext',
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    rollupOptions: {
      output: {
        entryFileNames: 'assets/hallow-ui.js',
        chunkFileNames: 'assets/[name].js',
        assetFileNames: (info) =>
          info.name && info.name.endsWith('.css')
            ? 'assets/hallow-ui.css'
            : 'assets/[name][extname]',
      },
    },
  },
});
