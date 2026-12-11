export type Status = 'PASS' | 'FAIL' | 'MANUAL' | 'NA' | 'ERROR';
export type Severity = 'high' | 'medium' | 'low';
export type Scenario = 'vulnerable' | 'hardened';
export interface Finding {
  id: string; kisa_ref: string | null; title: string; category: string;
  severity: Severity; status: Status; evidence: string; expected: string;
  remediation: string; references: string[];
}
export interface ModuleReport {
  status: 'completed' | 'not_run'; score: number | null; summary: Record<Status, number>;
  findings: Finding[]; target?: string;
  extras?: { top_sources?: { ip: string; count: number }[]; timeline?: { time: string; count: number }[] };
}
export interface ScenarioReport { score: number | null; summary: Record<Status, number>; modules: Record<string, ModuleReport> }
export interface Combined { generated_at: string; scenarios: Record<Scenario, ScenarioReport> }
export interface Row extends Finding { module: string }
export interface ChartDatum { name: string; value: number; secondary?: number }
