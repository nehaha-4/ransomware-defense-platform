import React, { useCallback, useEffect, useState } from 'react'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import PageHeader from '../components/PageHeader'
import PageGuide from '../components/PageGuide'
import ChartCard from '../components/charts/ChartCard'
import { axisProps, CHART, SERIES, tooltipProps } from '../components/charts/theme'
import { getModelInfo, getRecentPredictions, retrainModel, type Metrics, type MlRecent, type ModelInfo } from '../lib/extras'
import { timeAgo } from '../lib/live'
import { useRole } from '../lib/role'

const pct = (v: number) => `${(v * 100).toFixed(1)}%`

function Confusion({ title, m, tone }: { title: string; m: Metrics; tone: string }) {
  const cell = (label: string, value: number, good: boolean) => (
    <div className={`rounded-lg p-3 text-center ${good ? 'bg-emerald-500/15 text-emerald-200' : 'bg-rose-500/15 text-rose-200'}`}>
      <div className="text-2xl font-bold tabular-nums">{value}</div>
      <div className="text-[11px] opacity-80">{label}</div>
    </div>
  )
  return (
    <div>
      <div className={`text-sm font-semibold mb-2 ${tone}`}>{title}</div>
      <div className="grid grid-cols-[auto_1fr_1fr] gap-2 items-center text-xs">
        <span />
        <span className="text-center text-gray-400">Predicted ransomware</span>
        <span className="text-center text-gray-400">Predicted normal</span>
        <span className="text-gray-400 pr-1">Actually ransomware</span>
        {cell('caught (true positive)', m.confusion.tp, true)}
        {cell('missed (false negative)', m.confusion.fn, false)}
        <span className="text-gray-400 pr-1">Actually normal</span>
        {cell('false alarm (false positive)', m.confusion.fp, false)}
        {cell('correctly ignored', m.confusion.tn, true)}
      </div>
    </div>
  )
}

export default function ModelInsights() {
  const role = useRole()
  const [info, setInfo] = useState<ModelInfo | null>(null)
  const [recent, setRecent] = useState<MlRecent[]>([])
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      setInfo(await getModelInfo())
      setRecent(await getRecentPredictions())
      setError(null)
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'Model information is unavailable.')
    }
  }, [])
  useEffect(() => {
    void load()
    const timer = window.setInterval(() => { void load() }, 4000)
    return () => window.clearInterval(timer)
  }, [load])

  const meta = info?.meta
  const comparison = meta ? (['accuracy', 'precision', 'recall', 'f1'] as const).map(k => ({
    metric: k === 'f1' ? 'F1 score' : k[0].toUpperCase() + k.slice(1), ml: +(meta.ml[k] * 100).toFixed(1), rules: +(meta.rules[k] * 100).toFixed(1),
  })) : []
  const features = meta ? [...meta.features].sort((a, b) => b.importance - a.importance).map(f => ({ label: f.label, value: +(f.importance * 100).toFixed(1) })) : []
  const perType = meta ? meta.per_type.map(t => ({
    type: t.type, ml: +(100 * t.ml_correct / t.count).toFixed(0), rules: +(100 * t.rules_correct / t.count).toFixed(0), kind: t.label ? 'ransomware' : 'normal',
  })).sort((a, b) => (a.rules - a.ml) - (b.rules - b.ml)) : []

  async function retrain() {
    try {
      await retrainModel()
      void load()
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'Retraining failed to start.')
    }
  }

  return (
    <div>
      <PageHeader title="Machine-Learning Model" subtitle="A random-forest model checks every file next to the rule engine and gives a second, learned opinion."
        actions={role === 'admin' ? (
          <button className="btn btn-primary" disabled={info?.training.running} onClick={() => { void retrain() }}>
            {info?.training.running ? 'Training… (about 30 s)' : 'Retrain model'}
          </button>
        ) : null} />
      <PageGuide page="ml" />
      {error ? <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-sm text-rose-200" role="alert">{error}</div> : null}
      {info && !info.available ? <div className="card p-4 mb-4 text-sm text-gray-300">{info.detail}</div> : null}

      {meta ? (
        <>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-5">
            {[
              ['ML accuracy', pct(meta.ml.accuracy), 'text-sky-300'],
              ['Rules accuracy', pct(meta.rules.accuracy), 'text-gray-200'],
              ['Ransomware caught by ML', pct(meta.ml.recall), 'text-emerald-300'],
              ['False alarms (ML)', String(meta.ml.confusion.fp), 'text-amber-300'],
            ].map(([label, value, tone]) => (
              <div key={label} className="card p-4">
                <div className="text-xs uppercase tracking-wide text-gray-400">{label}</div>
                <div className={`text-2xl font-bold mt-1 ${tone}`}>{value}</div>
              </div>
            ))}
          </div>

          <div className="grid gap-4 xl:grid-cols-2 mb-4">
            <ChartCard title="ML model versus rule engine" subtitle={`Same ${meta.test_samples} test files, never seen in training`} footnote={meta.note}>
              <div className="h-64" role="img" aria-label="Accuracy, precision, recall and F1 of the ML model and the rule engine">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={comparison} margin={{ top: 8, right: 12, bottom: 0, left: -12 }} barCategoryGap="25%">
                    <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" vertical={false} />
                    <XAxis dataKey="metric" {...axisProps} />
                    <YAxis domain={[0, 100]} {...axisProps} unit="%" />
                    <Tooltip {...tooltipProps} formatter={(v) => [`${v}%`]} />
                    <Legend wrapperStyle={{ fontSize: 12, color: CHART.text }} />
                    <Bar dataKey="ml" name="ML model" fill={SERIES[0]} radius={[3, 3, 0, 0]} />
                    <Bar dataKey="rules" name="Rule engine" fill="#64748b" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </ChartCard>
            <ChartCard title="Confusion matrix" subtitle="What each engine got right and wrong on the test files">
              <div className="space-y-4">
                <Confusion title="ML model" m={meta.ml} tone="text-sky-300" />
                <Confusion title="Rule engine" m={meta.rules} tone="text-gray-300" />
              </div>
            </ChartCard>
          </div>

          <div className="grid gap-4 xl:grid-cols-2 mb-4">
            <ChartCard title="Accuracy by type of file" subtitle="Where learning beats fixed rules" footnote="Rules miss partly encrypted documents and ransom notes with ordinary names; the model learns those patterns.">
              <div style={{ height: Math.max(220, perType.length * 26) }} role="img" aria-label="Accuracy per file type for ML and rules">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={perType} layout="vertical" margin={{ top: 4, right: 16, bottom: 0, left: 8 }} barCategoryGap="20%">
                    <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" horizontal={false} />
                    <XAxis type="number" domain={[0, 100]} {...axisProps} unit="%" />
                    <YAxis type="category" dataKey="type" width={210} {...axisProps} tick={{ fill: CHART.text, fontSize: 11 }} />
                    <Tooltip {...tooltipProps} formatter={(v) => [`${v}%`]} />
                    <Legend wrapperStyle={{ fontSize: 12, color: CHART.text }} />
                    <Bar dataKey="ml" name="ML model" fill={SERIES[0]} />
                    <Bar dataKey="rules" name="Rule engine" fill="#64748b" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </ChartCard>
            <ChartCard title="What the model looks at" subtitle="Feature importance (share of the forest's decisions)">
              <div style={{ height: Math.max(220, features.length * 22) }} role="img" aria-label="Feature importance">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={features} layout="vertical" margin={{ top: 4, right: 16, bottom: 0, left: 8 }}>
                    <CartesianGrid stroke={CHART.grid} strokeDasharray="2 4" horizontal={false} />
                    <XAxis type="number" {...axisProps} unit="%" />
                    <YAxis type="category" dataKey="label" width={230} {...axisProps} tick={{ fill: CHART.text, fontSize: 11 }} />
                    <Tooltip {...tooltipProps} formatter={(v) => [`${v}%`, 'importance']} />
                    <Bar dataKey="value" name="Importance" fill={SERIES[2]} radius={[0, 3, 3, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </ChartCard>
          </div>

          <div className="grid gap-4 xl:grid-cols-[1fr_380px]">
            <section className="card p-4">
              <h2 className="font-semibold text-white mb-2">Live predictions on this PC</h2>
              {recent.length === 0 ? <p className="text-sm text-gray-400">Predictions appear here as files change in the watched folders.</p> : (
                <table className="w-full text-sm">
                  <thead className="text-xs text-gray-400 text-left"><tr><th className="py-1">When</th><th>File</th><th>ML probability</th><th>Rule risk</th><th className="hidden md:table-cell">Why</th></tr></thead>
                  <tbody>
                    {recent.slice(0, 25).map((r, i) => (
                      <tr key={i} className="border-t border-gray-800 align-top">
                        <td className="py-1.5 text-xs text-gray-400 whitespace-nowrap">{timeAgo(r.at)}</td>
                        <td className="py-1.5 text-gray-200 break-all">{r.name}</td>
                        <td className="py-1.5">
                          <div className="flex items-center gap-2">
                            <div className="w-20 h-2 rounded bg-gray-700 overflow-hidden"><div className={`h-full ${r.ml.probability >= 0.5 ? 'bg-rose-500' : 'bg-emerald-500'}`} style={{ width: `${r.ml.probability * 100}%` }} /></div>
                            <span className="tabular-nums text-xs">{Math.round(r.ml.probability * 100)}%</span>
                          </div>
                        </td>
                        <td className="py-1.5 tabular-nums">{r.risk}</td>
                        <td className="py-1.5 text-xs text-gray-400 hidden md:table-cell">{r.ml.reasons.join('; ')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
            <section className="card p-4 text-sm text-gray-300 space-y-2">
              <h2 className="font-semibold text-white">How it was built</h2>
              <p>{meta.algorithm}.</p>
              <p>Trained on {meta.train_samples} files: real ones from the NapierOne research data set (normal files and files encrypted by real ransomware) and generated ones. Tested on {meta.test_samples} other real files, with ransomware families it had never seen.</p>
              <p>{meta.features.length} features per file: entropy of the start, end and sample, byte uniformity, printable text, whether the file signature and ending match its type, ransomware extensions, ransom-note names and words, and size.</p>
              <p>When the model is at least 75% sure a file is ransomware and the rules saw little, it adds evidence to the risk score; otherwise its probability is shown next to the rule score.</p>
              <p className="text-xs text-gray-500">Model {info?.version} · {info?.source} · trained {meta.trained_at ? new Date(meta.trained_at * 1000).toLocaleString() : '-'} in {meta.training_seconds} s{info?.training.error ? ` · last retrain failed: ${info.training.error}` : ''}</p>
            </section>
          </div>
        </>
      ) : null}
    </div>
  )
}
