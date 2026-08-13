/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        ink: '#0a0d0f',
        graphite: '#12171a',
        panel: '#161d21',
        line: '#232c31',
        phosphor: '#5ce6a6',
        phosphorDim: '#2c8f68',
        threat: '#ff6b5e',
        amber: '#e8b95c',
        fog: '#8fa3a3',
        mist: '#c9d6d6',
      },
      fontFamily: {
        display: ['"Space Grotesk"', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'monospace'],
      },
      backgroundImage: {
        grid: 'linear-gradient(rgba(92,230,166,0.05) 1px, transparent 1px), linear-gradient(90deg, rgba(92,230,166,0.05) 1px, transparent 1px)',
      },
      backgroundSize: {
        grid: '36px 36px',
      },
    },
  },
  plugins: [],
};
