import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "Segoe UI", "Roboto", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      colors: {
        soc: {
          rail: "#0B1220",
          railHover: "#152036",
          railActive: "#1E293B",
          surface: "#FFFFFF",
          canvas: "#F4F6F9",
          border: "#E2E8F0",
          ink: "#0F172A",
          muted: "#475569",
          accent: "#1D4ED8",
        },
      },
    },
  },
  plugins: [],
} satisfies Config;
