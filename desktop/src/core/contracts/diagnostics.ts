export interface DiagnosticItem {
  id: string;
  category: "toolchain" | "mcp" | "sample" | "system" | "pipeline";
  name: string;
  status: "pass" | "warn" | "fail" | "checking";
  detail: string;
}
