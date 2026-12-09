import {defineConfig} from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
    plugins: [react()],
    server: {
        // Bind IPv4 explicitly: some tooling/proxies resolve `localhost` to ::1 only.
        host: "127.0.0.1",
        port: 5173,
        strictPort: true,
    },
});
