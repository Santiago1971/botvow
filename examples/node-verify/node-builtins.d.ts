// Minimal Node built-in typings so the example type-checks with --strict
// and without adding @types/node. Runtime still uses Node's own modules.

declare const process: {
  argv: string[];
  exitCode?: number;
};

declare module "node:fs" {
  export function readFileSync(path: string, encoding: "utf8"): string;
}

declare module "node:path" {
  export function dirname(path: string): string;
  export function join(...parts: string[]): string;
}

declare module "node:url" {
  export function fileURLToPath(url: string | URL): string;
}
