// Mock switch. Public variables injected at build time (only NEXT_PUBLIC_-prefixed ones are readable in the browser).
// Set NEXT_PUBLIC_MOCK=1 on Vercel to serve the whole site from mocks, no backend needed.
export const MOCK = process.env.NEXT_PUBLIC_MOCK === "1";
