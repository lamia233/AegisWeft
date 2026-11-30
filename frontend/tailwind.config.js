/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#070b0d", 900: "#0b1215", 850: "#0f181c", 800: "#142026", 700: "#1d2d35", 600: "#2a3f49" },
        weft: { 300: "#7ee0c3", 400: "#4fd1aa", 500: "#2bb592", 600: "#1f8f74" },
      },
      fontFamily: { mono: ["ui-monospace", "SFMono-Regular", "Consolas", "monospace"] },
    },
  },
  plugins: [],
};
