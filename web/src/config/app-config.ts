import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "WACHANGA",
  version: packageJson.version,
  copyright: `© ${currentYear}, WACHANGA.`,
  meta: {
    title: "WACHANGA — Autonomous Penetration Testing Console",
    description: "LLM-driven autonomous penetration testing system console",
  },
};
