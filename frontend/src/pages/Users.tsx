import React, { useCallback, useEffect, useState } from 'react'
import { changePassword, createUser, deleteUser, listUsers, type ManagedUser } from '../api'
import PageHeader from '../components/PageHeader'
import { useSession } from '../lib/auth'
import PageGuide from '../components/PageGuide'

export default function Users() {
  const session = useSession()
  const [users, setUsers] = useState<ManagedUser[]>([])
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [form, setForm] = useState({ username: '', display_name: '', password: '', role: 'user' as 'admin' | 'user' })

  const load = useCallback(async () => {
    if (session?.offline) { setError('User management needs the server. Start the project with start.bat.'); return }
    try { setUsers((await listUsers()).items); setError(null) } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
  }, [session?.offline])
  useEffect(() => { void load() }, [load])

  const act = async (fn: () => Promise<unknown>, message: string) => {
    setError(null); setNotice(null)
    try { await fn(); setNotice(message); await load() } catch (e) { setError(e instanceof Error ? e.message : String(e)) }
  }

  return (
    <div className="max-w-5xl">
      <PageHeader title="Users & Roles" subtitle="Administrators manage accounts. Administrators get the full console; users get monitoring, alerts, scanning and training." />
      <PageGuide page="users" />
      {error ? <div role="alert" className="mb-4 text-sm text-red-300">{error}</div> : null}
      {notice ? <div role="status" className="mb-4 text-sm text-emerald-300">{notice}</div> : null}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <section className="card p-4 lg:col-span-2 overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-gray-400 text-left"><tr><th className="py-2">User</th><th className="py-2">Role</th><th className="py-2 text-right">Actions</th></tr></thead>
            <tbody>
              {users.map(user => (
                <tr key={user.username} className="border-t border-gray-800">
                  <td className="py-2.5"><div className="font-medium">{user.display_name || user.username}</div><div className="text-xs text-gray-500">{user.username}</div></td>
                  <td className="py-2.5"><span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${user.role === 'admin' ? 'bg-sky-600 text-white' : 'bg-gray-600 text-white'}`}>{user.role.toUpperCase()}</span></td>
                  <td className="py-2.5 text-right whitespace-nowrap">
                    <button className="text-xs text-sky-300 hover:underline mr-3" onClick={() => {
                      const password = window.prompt(`New password for ${user.username} (at least 8 characters)`)
                      if (password) void act(() => changePassword(user.username, password), `Password updated for ${user.username}.`)
                    }}>Reset password</button>
                    {user.username !== session?.user.username ? (
                      <button className="text-xs text-red-300 hover:underline" onClick={() => {
                        if (window.confirm(`Delete ${user.username}?`)) void act(() => deleteUser(user.username), `${user.username} deleted.`)
                      }}>Delete</button>
                    ) : <span className="text-xs text-gray-500">you</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
        <form className="card p-4 space-y-3" onSubmit={event => {
          event.preventDefault()
          void act(() => createUser(form), `Account ${form.username} created.`).then(() => setForm({ username: '', display_name: '', password: '', role: 'user' }))
        }}>
          <h2 className="text-sm font-semibold">Add account</h2>
          <input className="input w-full" placeholder="Username" value={form.username} onChange={e => setForm({ ...form, username: e.target.value })} required minLength={3} pattern="[A-Za-z0-9_.\-]+" />
          <input className="input w-full" placeholder="Display name" value={form.display_name} onChange={e => setForm({ ...form, display_name: e.target.value })} />
          <input className="input w-full" type="password" placeholder="Password (8+ characters)" value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} required minLength={8} />
          <select className="input w-full" value={form.role} onChange={e => setForm({ ...form, role: e.target.value as 'admin' | 'user' })}>
            <option value="user">User (analyst)</option>
            <option value="admin">Administrator</option>
          </select>
          <button className="btn btn-primary w-full justify-center">Create account</button>
        </form>
      </div>
    </div>
  )
}
