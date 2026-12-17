/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        midnight: "#0b1324",
        panel: "#111d32",
        mint: "#6ee7c0",
      },
    },
  },
  plugins: [],
};
