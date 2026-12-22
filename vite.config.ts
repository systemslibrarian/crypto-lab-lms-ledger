import { defineConfig } from 'vite'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'lms-ledger-python-kit.zip', prefix: 'lms-ledger-python-kit' }),
  ],
  base: '/crypto-lab-lms-ledger/',
  build: { target: 'es2022' },
})
