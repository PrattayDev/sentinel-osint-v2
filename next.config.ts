import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  serverExternalPackages: ["@electric-sql/pglite", "pg", "sharp", "tesseract.js", "fontkit"],
  outputFileTracingIncludes: {
    "/**": ["./supabase/migrations/**/*"],
    // Fonts for PDF reports, read from disk in src/lib/reports/pdf-text.ts
    "/api/reports": [
      "./node_modules/@expo-google-fonts/noto-sans/{400Regular,700Bold}/*.ttf",
      "./node_modules/@expo-google-fonts/noto-sans-bengali/{400Regular,700Bold}/*.ttf",
    ],
  },
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=()",
          },
          {
            key: "Content-Security-Policy",
            value:
              "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';",
          },
        ],
      },
    ];
  },
};

export default nextConfig;
