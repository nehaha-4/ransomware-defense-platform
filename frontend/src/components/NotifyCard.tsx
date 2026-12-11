import React, { useEffect, useState } from 'react'
import { getNotifySettings, saveNotifySettings, testNotification, type NotifySettings } from '../lib/extras'
import { useRole } from '../lib/role'

/** Settings card: email and Telegram alerts for critical threats (administrators). */
export default function NotifyCard() {
  const role = useRole()
  const [cfg, setCfg] = useState<NotifySettings | null>(null)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (role !== 'admin') return
    getNotifySettings().then(setCfg).catch(exc => setMessage({ ok: false, text: exc instanceof Error ? exc.message : 'Unavailable' }))
  }, [role])

  if (role !== 'admin') return null
  const email = cfg?.email
  const tg = cfg?.telegram
  const setEmail = (patch: Partial<NotifySettings['email']>) => cfg && setCfg({ ...cfg, email: { ...cfg.email, ...patch } })
  const setTg = (patch: Partial<NotifySettings['telegram']>) => cfg && setCfg({ ...cfg, telegram: { ...cfg.telegram, ...patch } })

  async function save(then?: 'email' | 'telegram') {
    if (!cfg) return
    setBusy(true)
    try {
      const saved = await saveNotifySettings({ min_risk: cfg.min_risk, dashboard_url: cfg.dashboard_url, email: cfg.email, telegram: cfg.telegram })
      setCfg(saved)
      if (then) {
        const result = await testNotification(then)
        setMessage({ ok: true, text: `Test ${then === 'email' ? 'e-mail' : 'Telegram message'} sent. ${result.detail}` })
      } else {
        setMessage({ ok: true, text: 'Alert settings saved.' })
      }
    } catch (exc) {
      setMessage({ ok: false, text: exc instanceof Error ? exc.message : 'Could not save.' })
    } finally {
      setBusy(false)
    }
  }

  const field = 'input w-full text-sm mt-1'
  return (
    <section className="card p-5 lg:col-span-2" data-testid="notify-card">
      <h2 className="text-sm font-semibold mb-1">Phone and e-mail alerts</h2>
      <p className="text-xs text-gray-400 mb-4">
        When a threat at or above the risk level below is found, a message with the files, the program and the action taken is sent within a minute.
        Several threats close together are combined into one message. Passwords and tokens stay on this PC.
      </p>
      {!cfg ? <p className="text-xs text-gray-500">{message?.text ?? 'Loading…'}</p> : (
        <>
          <div className="grid sm:grid-cols-2 gap-4 mb-4">
            <label className="text-xs text-gray-300">Send alerts from risk
              <select className={field} value={cfg.min_risk} onChange={e => setCfg({ ...cfg, min_risk: Number(e.target.value) })}>
                <option value={75}>75 (critical only)</option><option value={50}>50 (high and critical)</option><option value={25}>25 (medium and above)</option>
              </select>
            </label>
            <label className="text-xs text-gray-300">Dashboard link in messages
              <input className={field} value={cfg.dashboard_url} onChange={e => setCfg({ ...cfg, dashboard_url: e.target.value })} />
            </label>
          </div>
          <div className="grid lg:grid-cols-2 gap-5">
            <fieldset className="rounded-lg border border-gray-700 p-4">
              <legend className="px-1 text-sm font-semibold text-gray-100">Telegram <span className="text-xs font-normal text-gray-400">(fastest, free)</span></legend>
              <label className="flex items-center gap-2 text-sm text-gray-200 mb-2"><input type="checkbox" checked={tg!.enabled} onChange={e => setTg({ enabled: e.target.checked })} /> Send Telegram alerts</label>
              <label className="block text-xs text-gray-300">Bot token
                <input className={field} type="password" autoComplete="off" placeholder={tg!.bot_token_set ? 'saved (leave empty to keep)' : '123456:ABC-...'} value={tg!.bot_token} onChange={e => setTg({ bot_token: e.target.value })} />
              </label>
              <label className="block text-xs text-gray-300 mt-2">Chat ID
                <input className={field} placeholder="e.g. 987654321" value={tg!.chat_id} onChange={e => setTg({ chat_id: e.target.value })} />
              </label>
              <p className="text-[11px] text-gray-500 mt-2">In Telegram, message <b>@BotFather</b>, send /newbot and copy the token. Then send any message to your new bot and open <span className="font-mono">api.telegram.org/bot&lt;token&gt;/getUpdates</span> to find your chat ID.</p>
              <button className="btn text-xs mt-3" disabled={busy} onClick={() => { void save('telegram') }}>Save and send test</button>
            </fieldset>
            <fieldset className="rounded-lg border border-gray-700 p-4">
              <legend className="px-1 text-sm font-semibold text-gray-100">E-mail</legend>
              <label className="flex items-center gap-2 text-sm text-gray-200 mb-2"><input type="checkbox" checked={email!.enabled} onChange={e => setEmail({ enabled: e.target.checked })} /> Send e-mail alerts</label>
              <div className="grid grid-cols-3 gap-2">
                <label className="col-span-2 text-xs text-gray-300">SMTP server<input className={field} value={email!.smtp_host} onChange={e => setEmail({ smtp_host: e.target.value })} /></label>
                <label className="text-xs text-gray-300">Port<input className={field} type="number" value={email!.smtp_port} onChange={e => setEmail({ smtp_port: Number(e.target.value) })} /></label>
              </div>
              <label className="block text-xs text-gray-300 mt-2">Security
                <select className={field} value={email!.security} onChange={e => setEmail({ security: e.target.value as 'starttls' | 'ssl' | 'none' })}>
                  <option value="starttls">STARTTLS (port 587)</option><option value="ssl">SSL (port 465)</option><option value="none">None</option>
                </select>
              </label>
              <div className="grid grid-cols-2 gap-2 mt-2">
                <label className="text-xs text-gray-300">Username<input className={field} autoComplete="off" value={email!.username} onChange={e => setEmail({ username: e.target.value })} /></label>
                <label className="text-xs text-gray-300">Password / app password
                  <input className={field} type="password" autoComplete="off" placeholder={email!.password_set ? 'saved (leave empty to keep)' : ''} value={email!.password} onChange={e => setEmail({ password: e.target.value })} />
                </label>
              </div>
              <label className="block text-xs text-gray-300 mt-2">Send to (comma separated)<input className={field} value={email!.recipients} onChange={e => setEmail({ recipients: e.target.value })} /></label>
              <p className="text-[11px] text-gray-500 mt-2">Gmail: turn on 2-step verification, create an <b>App password</b> (Google Account → Security → App passwords) and use it here with smtp.gmail.com, port 587.</p>
              <button className="btn text-xs mt-3" disabled={busy} onClick={() => { void save('email') }}>Save and send test</button>
            </fieldset>
          </div>
          <div className="flex items-center gap-3 mt-4">
            <button className="btn btn-primary" disabled={busy} onClick={() => { void save() }}>Save alert settings</button>
            {message ? <span role="status" className={`text-xs ${message.ok ? 'text-emerald-300' : 'text-amber-300'}`}>{message.text}</span> : null}
          </div>
          {cfg.history && cfg.history.length ? (
            <div className="mt-4 text-xs text-gray-400">
              <div className="font-semibold text-gray-300 mb-1">Recently sent</div>
              {cfg.history.slice().reverse().map((h, i) => (
                <div key={i}>{new Date(h.at * 1000).toLocaleString()} · {h.subject} · {Object.entries(h.results).map(([c, r]) => `${c}: ${r.status}`).join(', ')}</div>
              ))}
            </div>
          ) : null}
        </>
      )}
    </section>
  )
}
