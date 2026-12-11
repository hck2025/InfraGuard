import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { ChartDatum } from './types';

export function BarGraph({ data, compare = false, label }: { data: ChartDatum[]; compare?: boolean; label: string }) {
  return <div role="img" aria-label={label} style={{ width: '100%', height: 275, minWidth: 0 }}><ResponsiveContainer width="100%" height="100%"><BarChart data={data} layout="vertical" margin={{ left: 0, right: 15 }}><CartesianGrid strokeDasharray="3 3" horizontal={false} /><XAxis type="number" tick={{ fontSize: 10 }} /><YAxis dataKey="name" type="category" width={82} tick={{ fontSize: 10 }} /><Tooltip /><Bar dataKey="value" name={compare ? '취약 환경 / 취약' : '개수'} fill="#da795e" radius={3} isAnimationActive={false} />{compare && <Bar dataKey="secondary" name="조치 후 / 양호" fill="#179d87" radius={3} isAnimationActive={false} />}</BarChart></ResponsiveContainer></div>;
}

export function LineGraph({ data, label }: { data: ChartDatum[]; label: string }) {
  return <div role="img" aria-label={label} style={{ width: '100%', height: 220, minWidth: 0 }}><ResponsiveContainer width="100%" height="100%"><LineChart data={data}><CartesianGrid strokeDasharray="3 3" /><XAxis dataKey="name" tick={{ fontSize: 9 }} /><YAxis allowDecimals={false} tick={{ fontSize: 10 }} /><Tooltip /><Line dataKey="value" name="패킷 수" stroke="#179d87" isAnimationActive={false} /></LineChart></ResponsiveContainer></div>;
}
