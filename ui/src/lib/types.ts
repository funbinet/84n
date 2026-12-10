export type PhaseSummary = { id: string; name: string; capability_count: number };
export type CapabilitySummary = { id: string; phase: string; label: string; summary: string; risk: string; noise: string; binaries?: string[] };
export type InputSpec = { key: string; type: string; required: boolean; default: string; help: string };
export type OperationSpec = { index: number; name: string; binary: string; args: string[]; output: string; timeout: number; inputs?: InputSpec[]; runner?: string; out_file?: string; timeout_class?: string; depth?: string; requires_artifacts?: string[]; provides?: string[]; success_regex?: string; post?: string[] };
export type CapabilityDetail = CapabilitySummary & {
  mitre: string[]; platforms: string[]; privileges: string[]; network: boolean;
  parser: string; timeout: number; opsec_safe: boolean; inputs: InputSpec[]; operations: OperationSpec[];
  schema?: number; requires_artifacts?: string[]; provides?: string[];
};
export type ParsedAsset = { kind: string; key: string; attrs: Record<string, unknown> };
export type ParsedFinding = { title: string; detail: string; severity: string; confidence: number; mitre: string[] };
export type ParseOutcome = { assets: ParsedAsset[]; findings: ParsedFinding[]; unparsed_count: number };
export type ParseStats = { assets: number; findings: number; unparsed: number };
export type RunArtifacts = { run_dir?: string; raw_stdout?: string; raw_stderr?: string; manifest?: string; processed_txt?: string; processed_json?: string };
export type RunResult = {
  run_id: string; capability_id: string; operation_index: number; operation_name: string;
  provider: string; command_preview: string; exit_code: number; status: string;
  stdout: string; stderr: string; duration_ms: number; parsed: ParseOutcome; parse_stats: ParseStats;
  started_at: string; finished_at: string; stage?: string; failure_reason?: string; artifacts?: RunArtifacts;
  inputs?: Record<string, string>; processed_text?: string;
};
export type RunEvent =
  | { type: "status"; run_id: string; status: string }
  | { type: "stage"; run_id: string; stage: string; message: string }
  | { type: "stdout"; run_id: string; line: string }
  | { type: "stderr"; run_id: string; line: string }
  | { type: "parsed"; run_id: string; assets: number; findings: number; unparsed: number }
  | { type: "completed"; run_id: string; exit_code: number; status: string; duration_ms: number }
  | { type: "error"; run_id: string; message: string };
