const path = require("path");
const panel = path.resolve(__dirname, "../../panel");

/** Configuración única del panel (antes repetida en todas las páginas). */
module.exports = {
  darkMode: "class",
  content: [
    panel + "/*.html",
    panel + "/vendor/{engine-panel,export,finding-dossier,findings-inbox,i18n,panel-live,ui-kit}.js",
  ],
  theme: {
    extend: {
      "colors": {
        "primary-fixed": "#d3e3ff",
        "background": "#f7fafe",
        "inverse-primary": "#a3c9ff",
        "surface-container-lowest": "#ffffff",
        "on-secondary-container": "#54637d",
        "on-tertiary-fixed-variant": "#005046",
        "surface-tint": "#0060ab",
        "on-tertiary": "#ffffff",
        "on-error-container": "#93000a",
        "on-tertiary-fixed": "#00201b",
        "inverse-on-surface": "#eef1f5",
        "primary-fixed-dim": "#a3c9ff",
        "on-surface-variant": "#404752",
        "tertiary-container": "#0a8575",
        "on-primary": "#ffffff",
        "surface-bright": "#f7fafe",
        "secondary": "#505f79",
        "surface-container": "#ebeef2",
        "on-secondary-fixed-variant": "#394760",
        "on-surface": "#181c1f",
        "secondary-fixed-dim": "#b8c7e5",
        "secondary-fixed": "#d5e3ff",
        "tertiary-fixed": "#91f4e1",
        "surface-variant": "#e0e3e7",
        "inverse-surface": "#2d3134",
        "on-error": "#ffffff",
        "error": "#ba1a1a",
        "surface-dim": "#d7dade",
        "secondary-container": "#d1e0ff",
        "tertiary": "#006a5c",
        "surface-container-highest": "#e0e3e7",
        "surface-container-low": "#f1f4f8",
        "outline": "#717783",
        "surface-container-high": "#e5e8ec",
        "on-background": "#181c1f",
        "on-primary-fixed": "#001c39",
        "on-primary-container": "#ffffff",
        "primary": "#005faa",
        "error-container": "#ffdad6",
        "on-secondary-fixed": "#0c1c32",
        "tertiary-fixed-dim": "#75d8c5",
        "on-secondary": "#ffffff",
        "primary-container": "#0078d4",
        "surface": "#f7fafe",
        "on-primary-fixed-variant": "#004883",
        "on-tertiary-container": "#ffffff",
        "outline-variant": "#c0c7d4"
      },
      "borderRadius": {
        "DEFAULT": "0.25rem",
        "lg": "0.5rem",
        "xl": "0.75rem",
        "full": "9999px"
      },
      "spacing": {
        "base": "4px",
        "lg": "24px",
        "container-max": "1440px",
        "sm": "8px",
        "md": "16px",
        "xs": "4px",
        "gutter": "16px",
        "xl": "32px"
      },
      "fontFamily": {
        "headline-xl": [
          "Inter",
          "system-ui",
          "sans-serif"
        ],
        "mono-md": [
          "JetBrains Mono",
          "ui-monospace",
          "monospace"
        ],
        "label-md": [
          "Inter",
          "system-ui",
          "sans-serif"
        ],
        "body-md": [
          "Inter",
          "system-ui",
          "sans-serif"
        ],
        "headline-md": [
          "Inter",
          "system-ui",
          "sans-serif"
        ],
        "body-lg": [
          "Inter",
          "system-ui",
          "sans-serif"
        ],
        "body-sm": [
          "Inter",
          "system-ui",
          "sans-serif"
        ],
        "headline-lg": [
          "Inter",
          "system-ui",
          "sans-serif"
        ]
      },
      "fontSize": {
        "headline-xl": [
          "32px",
          {
            "lineHeight": "40px",
            "letterSpacing": "-0.02em",
            "fontWeight": "700"
          }
        ],
        "mono-md": [
          "13px",
          {
            "lineHeight": "20px",
            "fontWeight": "400"
          }
        ],
        "label-md": [
          "12px",
          {
            "lineHeight": "16px",
            "letterSpacing": "0.05em",
            "fontWeight": "600"
          }
        ],
        "body-md": [
          "14px",
          {
            "lineHeight": "20px",
            "fontWeight": "400"
          }
        ],
        "headline-md": [
          "20px",
          {
            "lineHeight": "28px",
            "fontWeight": "600"
          }
        ],
        "body-lg": [
          "16px",
          {
            "lineHeight": "24px",
            "fontWeight": "400"
          }
        ],
        "body-sm": [
          "12px",
          {
            "lineHeight": "16px",
            "fontWeight": "400"
          }
        ],
        "headline-lg": [
          "24px",
          {
            "lineHeight": "32px",
            "fontWeight": "600"
          }
        ]
      }
    },
  },
  plugins: [require("@tailwindcss/forms"), require("@tailwindcss/container-queries")],
};
