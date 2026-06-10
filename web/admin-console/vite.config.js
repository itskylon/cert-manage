import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const projectRoot = path.resolve(__dirname, "../..");

function readMaybe(filePath) {
  if (!filePath) {
    return undefined;
  }
  if (!fs.existsSync(filePath)) {
    return undefined;
  }
  return fs.readFileSync(filePath);
}

const target = process.env.ADMIN_API_TARGET || "https://localhost:29443";
const adminCert =
  process.env.ADMIN_DEV_CERT ||
  path.join(projectRoot, "work/runtime-admin-smoke/bootstrap-admin-cert.pem");
const adminKey =
  process.env.ADMIN_DEV_KEY ||
  path.join(projectRoot, "work/runtime-admin-smoke/bootstrap-admin-key.pem");
const adminCA =
  process.env.ADMIN_DEV_CA ||
  path.join(projectRoot, "work/runtime-admin-smoke/admin-root-ca.pem");

const agent = new https.Agent({
  cert: readMaybe(adminCert),
  key: readMaybe(adminKey),
  ca: readMaybe(adminCA),
  rejectUnauthorized: false
});

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api/admin": {
        target,
        changeOrigin: true,
        secure: false,
        agent
      }
    }
  }
});
