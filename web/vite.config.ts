import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      // Forward management API calls to the opsx control plane.
      '/api': { target: 'http://localhost:8080', ws: true },
    },
  },
})