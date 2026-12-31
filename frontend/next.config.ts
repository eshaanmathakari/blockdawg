import type { NextConfig } from "next";

// Resolve on the server. Never expose the Compose hostname to the browser.
const backend = process.env.BLOCKDAWG_BACKEND_URL || "http://127.0.0.1:8000";
const nextConfig: NextConfig = {
  async rewrites() {
    const paths = ["trace", "scan"];
    return paths.map((path) => {
      const source = `/api/v2/observatory/${path}/:path*`;
      return { source, destination: backend + source };
    });
  },
};

export default nextConfig;
